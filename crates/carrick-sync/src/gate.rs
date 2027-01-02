//! A piece of state, its lock and its waiters (GATE). Whoever changes the state hands each waiter
//! its result in the same lock hold.
use crate::{
    AlarmIs, Alerts, At, ChangeL, Current, Drain, Ended, Keep, Killed, Level, Locked, MayAllocate,
    MaySleep, MayWaitForever, Node, Observer, Owed, Platform, Spin, Ticks, TimerL, Top, Waits,
    Word, check,
    drain::Sleeps,
    list::{Crowd, Place, Queue, Who},
    must, stop,
    word::{Source, say},
    wrong,
};
use carrick_wire::Stumble;
use core::{
    any::{Any, TypeId},
    cmp::Ordering,
    convert::Infallible,
    fmt::{self, Debug},
    marker::PhantomData,
    ops::ControlFlow,
    pin::{Pin, pin},
    ptr,
};

#[cfg(test)]
mod holds;
#[cfg(test)]
pub(crate) mod looks;
mod meter;
pub use meter::*;
mod rounds;
pub use rounds::{
    A_PORTION, AlsoInRounds, Beside, Counts, InOrder, InRounds, Left, OnlyLooks, Round, RoundNr,
    Rounds,
};

/// Whether a gate's queue still holds any waiter when a hold ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    Empty,
    Waiting,
}
/// Where somebody stood who goes without a [`take`](State::take).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stood {
    First,
    /// Behind somebody else, who is still there.
    Behind,
}
/// What ends a [`wait_unless_killed`](Gate::wait_unless_killed), besides its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hears {
    EachKill,
    /// It's killed already, and stays for what its end needs. Only [`Word::kill_at_once`] ends that.
    OnlyAtOnce,
}
/// Where somebody waits at a gate.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stand {
    InLine,
    /// In the one place beside the queue: [`Gate::wait_beside`].
    Beside,
}
/// Something to wait for.
pub trait State: Send + 'static {
    /// Atomic state kept beside the gate's lock so fast paths can read or update it without taking the lock.
    /// Most states keep all their data inside `self` and use `()`.
    type Shared: Beside;
    type Want: Copy + Debug + Send;
    type Got: Send;
    const NAME: &'static str;
    /// Nobody overtakes the first waiter.
    const FIFO: bool = false;
    /// It says that a time is over. An object waits for that with [`Timers::enrol_timer`], and no other way builds.
    const TELLS_THE_TIME: bool = false;
    /// Whether only [`Timers::tick`] lets those in the queue go, a portion in each hold. Then somebody may stand there for whom there is something
    /// already: there is a [rest](Self::has_a_rest). In every other hold only whoever comes may go, and only that one.
    const ONLY_A_TICK_LETS_GO: bool = false;
    /// Somebody in the queue could go, and the next portion is on its way to them.
    fn has_a_rest(&self) -> bool {
        false
    }
    /// Waiters are kept ordered by [`Self::cmp_want`], so `settle` stops at the first non-ready
    /// waiter without blocking later-arriving ready waiters in `may_go`.
    const SORTED: bool = false;
    /// Ordering for a [`Self::SORTED`] state's queue (earliest woken first).
    fn cmp_want(_a: &Self::Want, _b: &Self::Want) -> Ordering {
        Ordering::Equal
    }
    /// True when fast-path holders may release `Shared` without taking the gate's lock.
    const EXTERNAL_RELEASE: bool = false;
    /// May a waiter with this want go now? It may look only at `self`, `shared` and `want`.
    fn ready(&self, shared: &Self::Shared, want: &Self::Want) -> bool;
    /// Called only when `ready` has just said yes, under the same lock.
    fn take(&mut self, shared: &Self::Shared, want: &Self::Want) -> Self::Got;
    /// Called at the start of every gate hold (before `catch_up`) to fence out fast-path entrants.
    fn enter_hold(&self, _shared: &Self::Shared) {}
    /// Called at the end of every gate hold (after `settle` and `audit`), with whether the queue still holds waiters.
    fn leave_hold(&self, _shared: &Self::Shared, _line: Line) {}
    /// For `audit` when `EXTERNAL_RELEASE` is true: checks readiness using what the gate last observed
    /// under its lock, ignoring fast-path reader releases in flight.
    fn ready_for_audit(&self, shared: &Self::Shared, want: &Self::Want) -> bool {
        self.ready(shared, want)
    }
    /// Somebody waits for this from now on, in the hold in which they line up. True if that has changed something, so that somebody else may
    /// go: whoever fetches what they wait for sleeps at the same gate. **Never true for nothing:** the gate then looks at its whole queue, and
    /// that costs the square of its length if everybody who lines up says so.
    fn comes(&mut self, _want: &Self::Want) -> bool {
        false
    }
    /// Nobody who still waits can be `ready` any more, whatever it wants. Then nobody looks at the rest of the queue.
    /// Only builds with debug assertions notice a state that says it too early; in others it is a silent lost wake-up.
    fn is_over(&self) -> bool {
        false
    }
    /// It keeps something about those who wait here, such as how many they are. Whoever comes says so in the closure that runs in its first
    /// hold. Then each of them ends in one [`take`](State::take) or in one [`left`](State::left).
    ///
    /// Only threads can wait for such a state, each for this alone. Nobody can be moved to another gate. And nobody overtakes the first
    /// one ([`FIFO`](State::FIFO)), because without an order nobody is the first.
    const KNOWS_ITS_LINE: bool = false;
    /// Some of those who wait here stand before all others: whoever [`stands_before`](State::stands_before). The others are its crowd. Nobody
    /// in the crowd is ever `ready`: only a [walk](Both::walk) gets at them. So nobody else looks at them either, however many they are.
    ///
    /// Such a state has a [`Crowd`] and lends it here, always the same one. The gate keeps in it where the crowd begins. So no other gate pays
    /// for that: there is one in each container, process and stream, and its size decides which piece of the heap they need.
    fn crowd(&self) -> Option<&Crowd> {
        None
    }
    /// Whoever wants this stands behind those who came before with such a want, and before the crowd.
    fn stands_before(_want: &Self::Want) -> bool {
        false
    }
    /// So many are in the queue, if it [knows its line](State::KNOWS_ITS_LINE). A test build counts them at the end of each hold.
    fn in_line(&self) -> u32 {
        0
    }
    /// Somebody goes without a [`take`](State::take), in this hold. That may let others go, so all are asked after it.
    fn left(&mut self, _shared: &Self::Shared, _want: &Self::Want, _stood: Stood) {}
}
/// For all that gives a state no chance to hear who comes.
pub(crate) const fn has_no_line<T: State>() {
    check(
        !T::KNOWS_ITS_LINE,
        "this state has to hear of everybody who waits for it",
    )
}
/// A state whose waiters never wait for a program or the host.
pub trait Prompt: State {}
/// A state for which somebody may wait who has what others need promptly, although a program may have to end first. That's all right only
/// because a kill ends the wait: [`Gate::wait_unless_killed`]. If it knows its line, whoever waits has to join that in the hold that
/// enrols it. So only the waits that run something of the caller's in there build: this one, [`Gate::wait_unless`] and
/// [`Gate::wait_with`].
pub trait UnlessKilled: State {}

/// The deadline is absolute, so waiting again after an interruption doesn't start it over.
#[derive(Clone, Copy, Debug, Default)]
pub struct Until {
    pub deadline: Option<Ticks>,
    /// Alerts that end the wait. A kill always does.
    pub accept: Alerts,
}

pub struct Gate<T: State, L: Spin, P: Platform> {
    shared: T::Shared,
    inner: Locked<Waiting<T, L, P>, L, P>,
}

pub(crate) struct Waiting<T: State, L: Spin, P: Platform> {
    pub(crate) state: T,
    queue: Queue<T, L, P>,
    /// One thread may wait here, beside the queue: [`Gate::wait_beside`]. It isn't linked.
    beside: Option<ptr::NonNull<Place<T, L, P>>>,
    /// Whoever is there could go, but the first in the queue has been killed and is about to leave. So nobody knows yet for whom that would be.
    /// The hold in which that one leaves asks again.
    first_is_leaving: bool,
    /// Somebody queues here who could go on, because a test wants it: [`Stumble::WaitOnce`]. Whoever has the lock next,
    /// lets them go first.
    #[cfg(carrick_planted)]
    late: bool,
    /// Those are asked just now.
    #[cfg(carrick_planted)]
    catches_up: bool,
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
            self.queue.is_empty() && self.beside.is_none(),
            "O4: a gate went away while something waited for it",
        )
    }
}

/// `Some` if `T` is [`Clock`], whose `Want` is [`Ticks`].
fn as_ticks<T: State>(want: &T::Want) -> Option<Ticks> {
    (TypeId::of::<T>() == TypeId::of::<Clock>()).then(|| {
        // SAFETY: `T` is `Clock`, so `T::Want` is `Ticks`.
        unsafe { *ptr::from_ref(want).cast::<Ticks>() }
    })
}

impl<T: State, L: Spin, P: Platform> Waiting<T, L, P> {
    /// It is there, and nobody else is first in line.
    pub(crate) fn may_go(&self, shared: &T::Shared, want: &T::Want) -> bool {
        (!T::FIFO || self.queue.is_empty() || wrong!(Barge)) && self.state.ready(shared, want)
    }
    /// The same for one who waits where it says. Nobody in the queue can go when a hold begins, so whoever comes to the place beside it
    /// goes past nobody.
    fn may_go_from(&self, stand: Stand, shared: &T::Shared, want: &T::Want) -> bool {
        match stand {
            Stand::InLine => self.may_go(shared, want),
            Stand::Beside => self.state.ready(shared, want) && !self.is_first_leaving(),
        }
    }
    /// Something else has ended the wait of the first one, and it's still in the queue.
    fn is_first_leaving(&self) -> bool {
        self.queue.first().is_some_and(|first| {
            // SAFETY: we hold the lock, and it is in our queue. A thread there can't end before it has had the lock.
            unsafe {
                match first.waiter().0 {
                    Who::Thread(word, _) => !(*word).waiting() && !wrong!(AKilledFirstOneCounts),
                    Who::Object(_) => false,
                }
            }
        })
    }
    /// True if `place` is the head of a FIFO queue (so removing it may unblock whoever follows).
    pub(crate) fn is_fifo_head(&self, place: &Place<T, L, P>) -> bool {
        T::FIFO && self.queue.first().is_some_and(|f| ptr::eq(f, place))
    }

    /// Joins the queue: sorted by deadline for [`Clock`], and at the back for everything else. True if somebody else may go because of that:
    /// [`State::comes`]. Every hold settles at its end, so only [`hold_raw`](Gate::hold_raw) needs to know.
    ///
    /// # Safety
    /// `place` is the caller's own and in no queue, and neither moves nor goes away until it has left
    /// this one. So does whoever waits in it. A thread's word has [joined](Word::joins) it.
    pub(crate) unsafe fn queue_up(
        &mut self,
        home: &Gate<T, L, P>,
        place: &Place<T, L, P>,
        who: Who<T, L, P>,
        want: T::Want,
    ) -> bool {
        place.move_to(home);
        // SAFETY: the caller's.
        unsafe { place.inner(|i| i.waiter = Some((who, want))) };
        // SAFETY: the caller's.
        unsafe { self.link(home, place, want) }
        // SAFETY: it has just joined.
        unsafe { self.has_looked(&home.shared, place) }
        if matches!(who, Who::Object(_)) {
            self.queue.knows(place)
        }
        self.state.comes(&want)
    }
    /// The same where it says.
    ///
    /// # Safety
    /// As for `queue_up`. Beside the queue, it's a thread, and only a grant ends its wait.
    unsafe fn stand_up(
        &mut self,
        stand: Stand,
        home: &Gate<T, L, P>,
        place: &Place<T, L, P>,
        word: &Word<P>,
        want: T::Want,
    ) {
        let who = Who::Thread(word, Source::Gate);
        // SAFETY: the caller's.
        unsafe { word.joins(place) };
        if stand == Stand::InLine {
            // SAFETY: the caller's.
            unsafe { self.queue_up(home, place, who, want) };
            return;
        }
        check(
            self.beside.is_none() || wrong!(ASecondOneBesideTheQueue),
            "somebody waits beside this queue already",
        );
        place.move_to(home);
        // SAFETY: the caller's.
        unsafe { place.inner(|i| i.waiter = Some((who, want))) };
        self.beside = Some(place.into());
        self.state.comes(&want);
    }
    /// Somebody was about to wait, and is told something else. It has said already that it comes.
    fn refuses<G>(&mut self, shared: &T::Shared, want: &T::Want, due: Alerts) -> First<G> {
        if T::KNOWS_ITS_LINE && !wrong!(WhoIsRefusedNeverLeaves) {
            let stood = if self.queue.is_empty() || wrong!(WhoIsRefusedWasTheFirst) {
                Stood::First
            } else {
                Stood::Behind
            };
            self.state.left(shared, want, stood)
        }
        First::Refused(due)
    }
    /// Takes `place` out of the queue if it's still there: whoever waits in it goes, and nobody has granted it anything. True if somebody
    /// else may go now.
    ///
    /// # Safety
    /// As for `leave`.
    unsafe fn gives_up(&mut self, shared: &T::Shared, place: &Place<T, L, P>) -> bool {
        let was_first = self.is_fifo_head(place);
        // SAFETY: the caller's.
        let (is_there, waiter) = (place.is_linked(), unsafe { place.inner(|i| i.waiter) });
        // SAFETY: the caller's.
        unsafe { self.queue.unlink(place, self.state.crowd()) };
        if !T::KNOWS_ITS_LINE || !is_there {
            return was_first;
        }
        let stood = if was_first || wrong!(EachOneLeavesAsTheFirst) {
            Stood::First
        } else {
            Stood::Behind
        };
        #[cfg(carrick_planted)]
        if wrong!(WhoLeavesSaysNothing) || !was_first && wrong!(OnlyTheFirstSaysThatItLeaves) {
            return true;
        }
        if let Some((_, want)) = waiter {
            self.state.left(shared, &want, stood)
        }
        !self.queue.is_empty() || !wrong!(NobodyIsAskedAfterTheLast)
    }
    /// Links `place` into the queue of `home`: sorted by deadline for [`Clock`], and at the back otherwise.
    ///
    /// # Safety
    /// As for `queue_up`. `place` has its waiter and its home already.
    unsafe fn link(&mut self, home: &Gate<T, L, P>, place: &Place<T, L, P>, want: T::Want) {
        if let Some(deadline) = as_ticks::<T>(&want) {
            let was_empty = self.queue.is_empty();
            let is_behind = |it: &Place<T, L, P>| {
                if wrong!(TickLooksAtOne) {
                    return false;
                }
                // SAFETY: we hold the lock, and it is in our queue.
                let (_, its) = unsafe { it.waiter() };
                as_ticks::<T>(&its).is_some_and(|its| {
                    let is_later = deadline < its || deadline == its && wrong!(EqualTimerGoesFirst);
                    is_later && !wrong!(TimerMiddleToBack)
                })
            };
            // SAFETY: the caller's.
            let is_first = unsafe { self.queue.insert_in_order(place, is_behind) };
            // If it's ready, the caller settles it now.
            let first = is_first && !self.state.ready(&home.shared, &want);
            let alarm = if first && (was_empty || !wrong!(OnlyTheFirstTimeTells)) {
                AlarmIs::TooLate
            } else {
                AlarmIs::Right
            };
            if let Some(clock) = (home as &dyn Any).downcast_ref::<Timers<P>>() {
                P::time_was_set(clock, alarm)
            }
        } else if T::SORTED && !wrong!(SortedInsertAtBack) {
            let before_first = self.queue.first().is_some_and(|f| {
                #[cfg(test)]
                looks::insert_step();
                // SAFETY: we hold the lock, and `f` is in our queue.
                let (_, its) = unsafe { f.waiter() };
                T::cmp_want(&want, &its) == Ordering::Less
            });
            let prev = if before_first {
                None
            } else {
                let mut prev = self.queue.tail();
                while let Some(p) = prev {
                    #[cfg(test)]
                    looks::insert_step();
                    // SAFETY: we hold the lock, and `p` is in our queue.
                    let (_, its) = unsafe { p.waiter() };
                    if T::cmp_want(&want, &its) != Ordering::Less {
                        break;
                    }
                    prev = self.queue.before(p);
                }
                prev
            };
            // SAFETY: the caller's.
            unsafe { self.queue.insert_after(prev, place) };
        } else if let Some(crowd) = self.state.crowd()
            && T::stands_before(&want)
            && !wrong!(TheLineIsBehindTheCrowd)
        {
            // SAFETY: the caller's.
            unsafe { self.queue.push_before_the_crowd(place, crowd) };
        } else {
            // SAFETY: the caller's.
            unsafe { self.queue.push(place, self.state.crowd()) };
        }
    }
    /// # Safety
    /// `place` isn't in another gate's queue.
    pub(crate) unsafe fn leave(&mut self, place: &Place<T, L, P>) {
        // SAFETY: the caller's.
        unsafe { self.queue.unlink(place, self.state.crowd()) }
    }
    /// `place` is an object's. True if it is in this gate's queue: [`Queue::has`].
    pub(crate) fn has(&self, place: &Place<T, L, P>) -> bool {
        self.queue.has(place)
    }

    /// The law: nobody is left waiting for something that is already true. Whoever changes a state that [`OnlyLooks`] sees to that in
    /// [rounds](Gate::changes), and no other hold changes it.
    pub(crate) fn settle(&mut self, shared: &T::Shared, at: &mut At<'_, L>) {
        #[cfg(carrick_planted)]
        let is_late = self.catches_up;
        #[cfg(not(carrick_planted))]
        let is_late = false;
        if (T::Shared::COUNTS_CHANGES
            || T::ONLY_A_TICK_LETS_GO && !wrong!(ASleeperTakesTheRestAlong))
            && !is_late
        {
            return;
        }
        #[cfg(carrick_planted)]
        if self.late || core::mem::take(&mut self.lawless) {
            return;
        }
        if wrong!(WhoIsBesideComesFirst) {
            self.settle_beside(shared);
        }
        loop {
            self.settle_queue(shared, at);
            // Its `take` can let somebody else go.
            if !self.settle_beside(shared) || wrong!(NobodyIsAskedAfterThePlaceBeside) {
                break;
            }
        }
    }
    /// The law for the one beside the queue, once nobody in it can go. True if it goes.
    fn settle_beside(&mut self, shared: &T::Shared) -> bool {
        self.first_is_leaving = false;
        let Some(place) = self.beside else {
            return false;
        };
        // SAFETY: we hold the lock, and it's there until it is granted.
        let place = unsafe { place.as_ref() };
        // SAFETY: as above.
        let (who, want) = unsafe { place.waiter() };
        if !self.state.ready(shared, &want) || wrong!(WhoIsBesideIsForgotten) {
            return false;
        }
        if self.is_first_leaving() {
            self.first_is_leaving = true;
            return false;
        }
        let Who::Thread(word, source) = who else {
            stop("an object waits beside a queue")
        };
        self.beside = None;
        // SAFETY: it's in its wait, and can't end before it has had our lock.
        let is_ours = unsafe { (*word).claim(source) };
        check(is_ours, "something else has ended a wait beside a queue");
        let got = self.state.take(shared, &want);
        // SAFETY: as above.
        unsafe { place.inner(|i| i.got = Some(got)) };
        true
    }
    fn settle_queue(&mut self, shared: &T::Shared, at: &mut At<'_, L>) {
        while !self.is_over() {
            let mut changed = false;
            let mut next = self.queue.first();
            while let Some(place) = next
                && !(changed && self.is_over())
                && !self
                    .state
                    .crowd()
                    .is_some_and(|crowd| crowd.begins_at(place))
            {
                P::looks_at_one();
                next = self.queue.after(place);
                // SAFETY: we hold the lock, and it is in our queue.
                let (who, want) = unsafe { place.waiter() };
                if !self.state.ready(shared, &want) {
                    if wrong!(AnyLookIsTheRounds) {
                        // SAFETY: as above.
                        unsafe { place.inner(|i| i.seen = shared.now()) }
                    }
                    let fifo = T::FIFO && !wrong!(FifoSkipsFirst);
                    let sorted = T::SORTED && !wrong!(SortedScansAll);
                    if fifo || sorted {
                        break;
                    }
                    continue;
                }
                if wrong!(SettleSkipsAnObject) && matches!(who, Who::Object(_)) {
                    continue;
                }
                // SAFETY: it is in our queue. If it's an object's, nobody uses `place` after this.
                changed |= unsafe { self.goes(shared, at, place.into()) }
            }
            // A `take` can let somebody else go, and so can a `left`.
            if !changed || wrong!(OnePass) {
                break;
            }
        }
    }
    /// Whoever waits in `place`, in this queue, leaves it with what it wants. False if something else had ended its wait before, and so
    /// nothing has changed for anybody.
    ///
    /// An object's place is in the object. After the grant that may run on another CPU, and be gone before we have returned. A reference
    /// among the arguments would have to stay valid until then. So this gets a pointer, as [`Node::grant`] does.
    ///
    /// # Safety
    /// `place` is in this queue. The caller uses it no more if an object waits there.
    unsafe fn goes(
        &mut self,
        shared: &T::Shared,
        at: &mut At<'_, L>,
        place: ptr::NonNull<Place<T, L, P>>,
    ) -> bool {
        // SAFETY: we hold the lock, and it is in our queue. This is a local, and nothing below uses it after a grant.
        let place = unsafe { place.as_ref() };
        // SAFETY: as above.
        let (who, want) = unsafe { place.waiter() };
        let is_first = self.queue.first().is_some_and(|f| ptr::eq(f, place));
        let stood = if is_first && !wrong!(WhoIsPassedOverStoodBehind) {
            Stood::First
        } else {
            Stood::Behind
        };
        // SAFETY: as above. It has gone, whoever decided so.
        unsafe { self.queue.unlink(place, self.state.crowd()) };
        match who {
            // SAFETY: a thread in our queue is in its wait. It can't end before it has had
            // our lock.
            Who::Thread(word, source) => match unsafe { (*word).claim(source) } {
                #[cfg(carrick_planted)]
                true if wrong!(GrantOutsideLock) => {
                    self.owed = Some(place.into());
                    false
                }
                true => {
                    if self.queue.is_empty() && wrong!(ParkedClearedBeforeLastGrant) {
                        self.state.leave_hold(shared, Line::Empty);
                    }
                    let got = self.state.take(shared, &want);
                    // SAFETY: as above.
                    unsafe { place.inner(|i| i.got = Some(got)) };
                    true
                }
                #[cfg(carrick_planted)]
                false if wrong!(TakeBeforeClaim) => {
                    drop(self.state.take(shared, &want));
                    false
                }
                // Something else ended its wait. For a plain wait it is on its way here to leave,
                // so the wake skips it and moves on to the next sleeper. For a `wait_with_rearm`
                // wait it may re-arm in place, so grant and count it (a re-armable sleeper that
                // has just been killed while still queued therefore uses up a wake; both orders
                // — woken first, then killed — are valid).
                false => {
                    // SAFETY: we hold the lock, and `place` stays valid until the thread leaves.
                    if place.is_rearmable() && !wrong!(WakeSkipsRearmable) {
                        let got = self.state.take(shared, &want);
                        // SAFETY: as above.
                        unsafe { place.inner(|i| i.got = Some(got)) };
                        !wrong!(WakeDoesntCountRearmable)
                    } else if T::KNOWS_ITS_LINE && !wrong!(ADeadOneIsSkippedInSilence) {
                        self.state.left(shared, &want, stood);
                        true
                    } else {
                        wrong!(AWakeCountsWhoHasGone)
                    }
                }
            },
            Who::Object(node) => {
                let got = self.state.take(shared, &want);
                // SAFETY: a node in our queue holds a count on its owner. After this, the
                // object may run on another CPU, and be gone.
                unsafe { Node::grant(node, at, got) };
                true
            }
        }
    }

    /// Nobody can go any more, so `settle` needn't look.
    fn is_over(&self) -> bool {
        // Whoever queued late may go although nothing has happened since.
        #[cfg(carrick_planted)]
        if self.catches_up {
            return false;
        }
        self.state.is_over() && !wrong!(OverIsNeverAsked)
    }
    /// The law for one who is in this queue: may it go?
    fn could_go(&self, shared: &T::Shared, place: &Place<T, L, P>, want: &T::Want) -> bool {
        let first = self.queue.first().is_some_and(|f| ptr::eq(f, place));
        let beside = !self.first_is_leaving && self.beside.is_some_and(|b| b == place.into());
        self.state.ready(shared, want) && (!T::FIFO || first || beside)
    }
    /// Stops a test build if somebody has been overlooked. It asks everyone, and not only those whom
    /// `settle` would, and also those whose wait has ended already, because `settle` takes them out. So
    /// it touches no atomic, and a model has no more orders to try.
    fn audit(&self, shared: &T::Shared) {
        if !cfg!(debug_assertions) {
            return;
        }
        #[cfg(carrick_planted)]
        if self.late {
            return;
        }
        let (mut next, mut before) = (self.queue.first(), None);
        let mut long = 0;
        let mut before_want = None;
        let mut all_have_looked = false;
        while let Some(place) = next {
            // SAFETY: we hold the lock, and it is in our queue.
            let (_, want) = unsafe { place.waiter() };
            let first = self.queue.first().is_some_and(|f| ptr::eq(f, place));
            let is_old = self.is_old(shared, place);
            check(
                !(is_old && all_have_looked),
                "I16: an old one stands behind one who has looked",
            );
            all_have_looked = !is_old;
            // Whoever made the change is on the way to all that are old.
            let overlooked = !is_old
                && self.state.ready_for_audit(shared, &want)
                && (!T::FIFO || first)
                && !self.state.has_a_rest();
            check(!overlooked, "I2: somebody waits for what is there");
            let due = as_ticks::<T>(&want);
            check(before <= due, "I2: a clock's queue is out of order");
            before = due;
            if T::SORTED {
                if let Some(prev) = &before_want {
                    check(
                        T::cmp_want(prev, &want) != Ordering::Greater,
                        "I2: a sorted queue is out of order",
                    );
                }
                before_want = Some(want);
            }
            long += 1;
            next = self.queue.after(place);
        }
        check(
            self.queue.is_as_its_tree(),
            "I17: a queue's tree isn't its queue",
        );
        check(
            !T::KNOWS_ITS_LINE || self.state.in_line() == long,
            "I14: a state is wrong about who waits for it",
        );
        if let Some(place) = self.beside
            && !self.first_is_leaving
        {
            // SAFETY: we hold the lock, and it's there until it is granted.
            let (_, want) = unsafe { place.as_ref().waiter() };
            check(
                !self.state.ready_for_audit(shared, &want),
                "I2: the one beside the queue waits for what is there",
            )
        }
    }

    /// For whoever has just taken the lock. Nothing has changed here since somebody queued late, so they go as they could
    /// have gone then.
    #[cfg(carrick_planted)]
    fn catch_up(&mut self, shared: &T::Shared, at: &mut At<'_, L>) {
        if core::mem::take(&mut self.late) {
            self.catches_up = true;
            self.settle(shared, at);
            self.catches_up = false
        }
    }

    /// For the idle check: what does whoever waits in `place` wait for, and should it have gone on?
    ///
    /// # Safety
    /// `place` is in this queue.
    pub(crate) unsafe fn look(
        &self,
        shared: &T::Shared,
        place: &Place<T, L, P>,
        out: &mut dyn fmt::Write,
    ) -> Waits {
        // SAFETY: the caller's, and whoever can reach `self` holds the lock.
        let (_, want) = unsafe { place.waiter() };
        let overlooked = self.could_go(shared, place, &want);
        let ready = if overlooked { ", which is there" } else { "" };
        say(out, format_args!("{} ({want:?}){ready}", T::NAME));
        if overlooked {
            Waits::Overlooked
        } else {
            Waits::Rightly
        }
    }

    /// Whoever waits in `place`, in this queue, goes to the back of the one of `home` and wants this there. That is `to`, or this queue again.
    /// False if its wait was over already. Then it's in no queue any more.
    fn moves(
        &mut self,
        to: Option<&mut Self>,
        home: &Gate<T, L, P>,
        place: &Place<T, L, P>,
        want: T::Want,
    ) -> bool {
        // SAFETY: we hold the lock, and it is in our queue.
        let (who, _) = unsafe { place.waiter() };
        let Who::Thread(word, _) = who else {
            // It would have to be withdrawn from a gate that it never joined.
            stop("an object can't be moved to another gate")
        };
        // SAFETY: we hold both locks. A place stays valid until its thread leaves, under the
        // lock of the gate that it calls home.
        unsafe {
            self.queue.unlink(place, self.state.crowd());
            let rearmable = place.is_rearmable() && !wrong!(RequeueSkipsRearmable);
            if !(*word).waiting() && !rearmable && !wrong!(RequeueMovesClaimed) {
                return false; // it has its answer already
            }
            note!("a waiter is moved");
            place.inner(|i| i.waiter = Some((who, want)));
            place.move_to(home);
            match to {
                Some(to) => to.link(home, place, want),
                None => self.link(home, place, want),
            }
        }
        true
    }
    /// See [`Both::walk`]. `looks` is how many this hold may still look at.
    #[expect(
        clippy::too_many_arguments,
        reason = "two gates, and what one hold may do there"
    )]
    fn walk(
        &mut self,
        mut to: Option<&mut Self>,
        shared: &T::Shared,
        home: &Gate<T, L, P>,
        at: &mut At<'_, L>,
        looks: &mut u32,
        from: Begins,
        left: &mut ToFind,
        mut meets: impl FnMut(&T, &T::Want) -> Meets<T::Want>,
    ) -> Walked {
        const NO_CROWD: &str = "a walk of several holds needs a state with a crowd";
        let is_new = from == Begins::AtTheFront || wrong!(EachHoldBeginsAtTheFront);
        let mut next = match self.state.crowd() {
            Some(_) if is_new && wrong!(AWalkBeginsAtTheLine) => self.queue.first(),
            Some(crowd) if is_new => self.queue.crowds_first(crowd),
            Some(crowd) => self.queue.goes_on(crowd),
            None => {
                check(is_new, NO_CROWD);
                self.queue.first()
            }
        };
        while !left.is_none()
            && let Some(place) = next
        {
            if *looks == 0 && !wrong!(OneHoldLooksAtAll) {
                must(self.state.crowd(), NO_CROWD).goes_on_at(Some(place));
                return Walked::NotAll;
            }
            *looks = looks.saturating_sub(1);
            P::looks_at_one();
            next = self.queue.after(place);
            // SAFETY: we hold the lock, and it is in our queue.
            let (_, want) = unsafe { place.waiter() };
            let there = to.as_deref().map_or(&self.state, |to| &to.state);
            match meets(there, &want) {
                Meets::NotThis => {}
                Meets::This(_) if left.wakes > 0 => {
                    // SAFETY: it is in our queue. If it's an object's, nobody uses `place` after this.
                    if unsafe { self.goes(shared, at, place.into()) } {
                        left.wakes = left.wakes.saturating_sub(1)
                    }
                }
                Meets::This(want) => {
                    if self.moves(to.as_deref_mut(), home, place, want) {
                        left.moves = left.moves.saturating_sub(1)
                    }
                }
                Meets::NobodyFromHere => break,
            }
        }
        if let Some(crowd) = self.state.crowd() {
            crowd.goes_on_at::<T, L, P>(None)
        }
        Walked::ToItsEnd
    }
}
/// How many a [walk](Both::walk) still has to find. The first ones are woken, and those after them move.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ToFind {
    /// Bare: a count of waiters.
    pub wakes: u32,
    /// Bare: a count of waiters.
    pub moves: u32,
}
impl ToFind {
    fn is_none(self) -> bool {
        self == ToFind::default()
    }
}
/// What a [walk](Both::walk) does with somebody whom it meets.
#[derive(Clone, Copy, Debug)]
pub enum Meets<W> {
    /// It passes.
    NotThis,
    /// It wakes this one. If it has woken all that it should, this one moves, and wants this from then on.
    This(W),
    /// It ends here, and has nothing to do with this one or whoever stands behind.
    NobodyFromHere,
}
/// Where a hold of a [walk](Both::walk) begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Begins {
    /// At the crowd's first.
    AtTheFront,
    /// Where the hold before has stopped, or behind that one if they have left since.
    WhereItStopped,
}
/// How far a hold of a [walk](Both::walk) has come.
#[must_use = "a walk that isn't at its end goes on in the next hold"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walked {
    ToItsEnd,
    /// This hold has looked at as many as it may, and there are more.
    NotAll,
}
/// One of two gates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    One,
    Other,
}
/// One hold of two gates' locks, or of one if the two are the same: [`Gate::hold_two`].
pub struct Both<'a, 'h, T: State, L: Spin, P: Platform> {
    gates: [&'a Gate<T, L, P>; 2],
    one: &'a mut Waiting<T, L, P>,
    other: Option<&'a mut Waiting<T, L, P>>,
    at: &'a mut At<'h, L>,
    /// So many places this hold may still look at.
    looks: u32,
    #[cfg(carrick_planted)]
    most: u32,
}
impl<T: State, L: Spin, P: Platform> Both<'_, '_, T, L, P> {
    /// The second one is there only if it's another gate.
    pub fn states(&mut self) -> (&mut T, Option<&mut T>) {
        let other = self.other.as_deref_mut().map(|it| &mut it.state);
        (&mut self.one.state, other)
    }
    /// Walks along the crowd of one gate, and wakes those whom `meets` says, or moves them to the other gate. `meets` also hears the state of
    /// the gate to which it would move them. It ends once nobody is `left` to find.
    ///
    /// All walks of one hold together look at as many as [`Gate::hold_two`] says, and no more. A walk that hasn't come to its end by then goes
    /// on in another hold, [`Begins::WhereItStopped`]. A gate remembers one such place. So whoever walks there needs some way to keep other walks
    /// out until its own is at its end.
    pub fn walk(
        &mut self,
        side: Side,
        from: Begins,
        left: &mut ToFind,
        meets: impl FnMut(&T, &T::Want) -> Meets<T::Want>,
    ) -> Walked {
        let [one, other] = self.gates;
        let (here, to, gates) = match (side, self.other.as_deref_mut()) {
            (_, None) => (&mut *self.one, None, [one, one]),
            (Side::One, Some(it)) => (&mut *self.one, Some(it), [one, other]),
            (Side::Other, Some(it)) => (it, Some(&mut *self.one), [other, one]),
        };
        let [from_gate, to_gate] = gates;
        #[cfg(carrick_planted)]
        if wrong!(EachWalkHasItsOwnLooks) {
            self.looks = self.most
        }
        here.walk(
            to,
            &from_gate.shared,
            to_gate,
            self.at,
            &mut self.looks,
            from,
            left,
            meets,
        )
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

/// How a [`Gate::wait_with_rearm`] ended when it was not granted.
#[derive(Debug)]
pub enum RearmEnd {
    /// An alert was already due before the thread entered the gate's queue (so no wake could have targeted it).
    BeforeQueue(Ended),
    /// The thread entered the queue, then ended by timeout, kill, or an alert that `rearm` did not absorb.
    AfterQueue(Ended),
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
        const {
            check(
                T::FIFO || !T::KNOWS_ITS_LINE,
                "nobody is the first in a line without an order",
            )
        };
        Gate {
            shared: T::Shared::default(),
            inner: Locked::new(Waiting {
                state,
                queue: Queue::new(),
                beside: None,
                first_is_leaving: false,
                #[cfg(carrick_planted)]
                late: false,
                #[cfg(carrick_planted)]
                catches_up: false,
                #[cfg(carrick_planted)]
                lawless: false,
                #[cfg(carrick_planted)]
                owed: None,
            }),
        }
    }
    /// The atomic state kept beside the gate's lock.
    pub(crate) fn shared(&self) -> &T::Shared {
        &self.shared
    }
    /// Takes the lock for `f`, and then restores the law.
    pub(crate) fn hold<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut Waiting<T, L, P>, &mut At<'_, L>) -> R,
    ) -> R {
        self.hold_raw(at, |w, at| {
            let r = f(w, at);
            w.settle(&self.shared, at);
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
        self.inner.hold(at, |w, at| {
            let late_enter = T::EXTERNAL_RELEASE && wrong!(SlowPathChecksBeforeSettingParked);
            if !late_enter {
                w.state.enter_hold(&self.shared);
            }
            #[cfg(carrick_planted)]
            w.catch_up(&self.shared, at);
            let r = f(w, at);
            if late_enter {
                w.state.enter_hold(&self.shared);
            }
            w.audit(&self.shared);
            #[cfg(carrick_planted)]
            let forget_late = w.late && wrong!(LateForgetsParked);
            #[cfg(not(carrick_planted))]
            let forget_late = false;
            let line = if w.queue.is_empty() && w.beside.is_none() || forget_late {
                Line::Empty
            } else {
                Line::Waiting
            };
            w.state.leave_hold(&self.shared, line);
            r
        })
    }

    /// Another CPU stands in line at the lock of this gate, and goes first once the caller lets go of it. For whoever holds it, so
    /// that a test can bring two CPUs together here.
    pub fn others_want_it(&self, at: &At<'_, L>) -> bool {
        self.inner.others_want_it(at)
    }
    /// Looks at or changes the state. Waiters it satisfies are granted before the lock opens. Where everybody [only looks](OnlyLooks), this
    /// isn't for anybody.
    pub fn with<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        const {
            check(
                !T::Shared::COUNTS_CHANGES,
                "a gate where everybody only looks is changed in rounds",
            )
        };
        let r = self.hold(at, |w, at| f(&mut w.state, at));
        #[cfg(carrick_planted)]
        if wrong!(GrantOutsideLock) {
            self.inner.hold(at, |w, _| {
                let Some(place) = w.owed.take() else { return };
                // SAFETY: none. That's the mistake.
                unsafe {
                    let got = w.state.take(&self.shared, &place.as_ref().waiter().1);
                    place.as_ref().inner(|i| i.got = Some(got))
                }
            })
        }
        r
    }
    /// For calls that may not block. `None` means "not there", and nothing else.
    pub fn try_now<H: Level>(&self, at: &mut At<'_, H>, want: &T::Want) -> Option<T::Got> {
        const { no_clock::<T>() }
        const { has_no_line::<T>() };
        self.hold_raw(at, |w, at| {
            let got = w
                .may_go(&self.shared, want)
                .then(|| w.state.take(&self.shared, want));
            if got.is_some() && !wrong!(TryNowWithoutLaw) {
                w.settle(&self.shared, at);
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
        const { has_no_line::<T>() };
        for tries in 0.. {
            let (got, queued) = self.hold_raw(at, |w, at| {
                let got = w
                    .may_go(&self.shared, want)
                    .then(|| w.state.take(&self.shared, want));
                if got.is_some() {
                    w.settle(&self.shared, at);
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
        const { has_no_line::<T>() };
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
        self.wait_with(at, me, until, |s, at| veto(s, at).map(|()| want))
    }
    /// As `wait_unless`, but `want` is built from the gate's state under the lock that enrols.
    pub fn wait_with<H: MayWaitForever, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        until: Until,
        want: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<T::Want, E>,
    ) -> Result<Result<T::Got, Ended>, E> {
        self.wait_until_with(at, me, until, Goes::here::<P>(), want)
    }
    /// As [`wait_with`](Self::wait_with), and for each of `set` too. `want` looks first, in the hold that queues here. If it refuses,
    /// nobody has joined anything.
    ///
    /// If several are ready at once, this gate wins, and then the first of the set. All of them are asked before an alert counts. However it
    /// ends, only a watch that has won has a result afterwards: what one still had from an earlier wait is forgotten.
    pub fn wait_or_any<H: MayWaitForever, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        until: Until,
        set: &dyn WatchSet<P>,
        want: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<T::Want, E>,
    ) -> Result<Result<Won<T::Got>, Ended>, E> {
        const { has_no_line::<T>() };
        let accept = if wrong!(ASetIsDeafToAKill) {
            until.accept
        } else {
            until.accept.or(Alerts::KILL)
        };
        let deadline = (until.deadline).filter(|_| !wrong!(ASetForgetsItsTime));
        let goes = Goes::here::<P>();
        let stand = Stand::InLine;
        let sleeps = at_many::<H, P>();
        self.wait_among(
            at,
            me,
            stand,
            deadline,
            accept,
            sleeps,
            goes,
            &Among(set),
            want,
        )
    }
    /// As [`Self::wait_with`], but when a wait ends by the clock or by an alert, `rearm` may
    /// supply a new deadline so the thread sleeps on **without leaving this gate's queue**.
    ///
    /// Returning [`ControlFlow::Break`] ends the wait and unlinks the waiter; returning
    /// [`ControlFlow::Continue`] re-arms the thread's word under its current home gate's lock
    /// (following any requeue) so the initial check (`want`) is never re-run and no concurrent
    /// wake or requeue is lost.
    pub fn wait_with_rearm<H: MayWaitForever, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        until: Until,
        want: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<T::Want, E>,
        mut rearm: impl FnMut(&mut At<'_, H>, Ended) -> ControlFlow<Ended, Option<Ticks>>,
    ) -> Result<Result<T::Got, RearmEnd>, E> {
        const { no_clock::<T>() }
        const { has_no_line::<T>() };
        let accept = until.accept.or(Alerts::KILL);
        #[cfg(carrick_planted)]
        let goes = Goes::here::<P>();
        #[cfg(carrick_planted)]
        let killed = goes == Goes::Late && P::stays_until_killed(at);
        #[cfg(carrick_planted)]
        let goes = if killed { Goes::AtOnce } else { goes };
        let place = pin!(Place::new_rearmable());
        let place = place.as_ref();
        let who = Who::Thread(me.word(), Source::Gate);
        let first = self.hold(at, |w, at| {
            let want = want(&mut w.state, at)?;
            #[cfg(carrick_planted)]
            if killed && accept.both(Alerts::KILL).any() {
                return Ok(First::Refused(Alerts::KILL));
            }
            #[cfg(carrick_planted)]
            if goes == Goes::Late
                && !wrong!(NobodyQueuesLate)
                && w.may_go(&self.shared, &want)
                && me.word().arm(accept.both(Alerts::KILL)).is_ok()
            {
                w.late = true;
                // SAFETY: it is pinned here, and we don't return before we have left the queue.
                unsafe {
                    me.word().joins(&place);
                    w.queue_up(self, &place, who, want)
                };
                return Ok(First::Late);
            }
            if w.may_go(&self.shared, &want) {
                return Ok(First::Go(w.state.take(&self.shared, &want)));
            }
            if let Err(due) = me.word().arm(accept) {
                return Ok(First::Refused(due));
            }
            // SAFETY: it is pinned here, and we don't return before we have left the queue.
            unsafe {
                me.word().joins(&place);
                w.queue_up(self, &place, who, want)
            };
            Ok(First::Queued)
        })?;
        match first {
            First::Go(got) => return Ok(Ok(got)),
            First::Refused(due) => return Ok(Err(RearmEnd::BeforeQueue(Ended::by(due)))),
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
        let mut deadline = until.deadline;
        loop {
            let sleeps = Sleeps::for_long::<P>();
            #[cfg(carrick_planted)]
            let sleeps = if wrong!(ARearmingSleepIsMarkedShort) {
                sleeps.marked_short()
            } else {
                sleeps
            };
            sleep(at, me, deadline, sleeps);
            let (won, due) = me.word().disarm();
            let mut ended = match won {
                Source::Gate => {
                    let got = leaves(me, place, at);
                    return Ok(Ok(must(got, "I3: a gate won, but left no result")));
                }
                Source::Clock => timed_out(me, deadline),
                Source::Alert => {
                    check(due.any(), "I3: an alert won, but none is due");
                    Ended::by(due)
                }
            };
            loop {
                match rearm(at, ended) {
                    ControlFlow::Break(final_end) => {
                        let got = leaves(me, place, at);
                        if let Some(got) = got {
                            return Ok(Ok(got));
                        }
                        return Ok(Err(RearmEnd::AfterQueue(final_end)));
                    }
                    ControlFlow::Continue(next_deadline) => {
                        match rearm_in_place(place, at, me, accept) {
                            Rearm::Armed => {
                                deadline = next_deadline;
                                break;
                            }
                            Rearm::Granted(got) => {
                                if !wrong!(AGrantedRearmKeepsItsPlace) {
                                    // SAFETY: whoever granted it has taken it out of its queue.
                                    unsafe { me.word().left(ptr::NonNull::from(place.get_ref())) }
                                }
                                return Ok(Ok(got));
                            }
                            Rearm::Refused(new_due) => {
                                ended = Ended::by(new_due);
                            }
                        }
                    }
                }
            }
        }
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
        self.wait_until_with(at, me, until, goes, |s, at| veto(s, at).map(|()| want))
    }
    fn wait_until_with<H: MayWaitForever, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        until: Until,
        goes: Goes,
        want: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<T::Want, E>,
    ) -> Result<Result<T::Got, Ended>, E> {
        const { no_clock::<T>() }
        // `Mutex` is the only one who waits for its turn here.
        let accept = if wrong!(MutexHidesAKill) && T::NAME == "a sleeping lock" {
            until.accept
        } else {
            until.accept.or(Alerts::KILL)
        };
        let sleeps = Sleeps::for_long::<P>();
        #[cfg(carrick_planted)]
        let sleeps = if wrong!(ALongSleepIsMarkedShort) {
            sleeps.marked_short()
        } else {
            sleeps
        };
        self.wait_for(
            at,
            me,
            Stand::InLine,
            until.deadline,
            accept,
            sleeps,
            goes,
            want,
        )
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
        // Nor would a kill end this one.
        const { has_no_line::<T>() };
        let accept = if wrong!(PromptTakesKill) {
            Alerts::KILL
        } else {
            Alerts::NONE
        };
        let veto = |state: &mut T, _: &mut At<'_, L>| {
            first(state);
            Ok::<_, Infallible>(want)
        };
        let Ok(r) = self.wait_for(
            at,
            me,
            Stand::InLine,
            None,
            accept,
            Sleeps::promptly::<T>(),
            goes,
            veto,
        );
        must(r.ok(), "I8: a prompt wait ended without its result")
    }
    /// As [`Self::wait_prompt_after`], but a kill ends it. So it may sleep where the thread keeps something that others need promptly, and
    /// whoever is killed there comes back to put that in order. It hears that it's killed, and not that there is nothing for it: a page fault
    /// that hears the latter ends its whole process, and a sibling's `execve` kills only the thread.
    pub fn wait_unless_killed<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
        hears: Hears,
        first: impl FnOnce(&mut T),
    ) -> Result<T::Got, Killed>
    where
        T: UnlessKilled,
    {
        let accept = match hears {
            Hears::EachKill => Alerts::KILL.or(Alerts::AT_ONCE),
            Hears::OnlyAtOnce if wrong!(WhoStaysHearsEachKill) => Alerts::KILL,
            Hears::OnlyAtOnce => Alerts::AT_ONCE,
        };
        let veto = |state: &mut T, _: &mut At<'_, L>| {
            first(state);
            Ok::<_, Infallible>(want)
        };
        let goes = Goes::here::<P>();
        let Ok(r) = self.wait_for(
            at,
            me,
            Stand::InLine,
            None,
            accept,
            Sleeps::for_long::<P>(),
            goes,
            veto,
        );
        r.map_err(|ended| match ended {
            Ended::Killed(killed) => killed,
            Ended::Attention(_) | Ended::TimedOut => {
                stop("I3: a wait ended by what it didn't accept")
            }
        })
    }
    /// Waits in the one place beside the queue, for whoever has to do something when nobody in the queue can go. It's asked last, and is in
    /// nobody's way. A second one stops the kernel.
    ///
    /// Only a queue with an order has such a place. In any other, somebody who leaves lets nobody go, so nobody would ask here again.
    ///
    /// Nothing but its result ends this wait. So it's only for a thread of the kernel's own, which nobody kills.
    pub fn wait_beside<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
    ) -> T::Got {
        const { check(T::FIFO, "a queue without an order has no place beside it") };
        let veto = |_: &mut T, _: &mut At<'_, L>| Ok::<_, Infallible>(want);
        let goes = Goes::here::<P>();
        let sleeps = Sleeps::for_long::<P>();
        #[cfg(carrick_planted)]
        let sleeps = if wrong!(ASleepBesideIsMarkedShort) {
            sleeps.marked_short()
        } else {
            sleeps
        };
        let Ok(r) = self.wait_for(
            at,
            me,
            Stand::Beside,
            None,
            Alerts::NONE,
            sleeps,
            goes,
            veto,
        );
        must(r.ok(), "I8: a wait beside a queue ended without its result")
    }

    /// `goes` is about a thread that could go on.
    #[expect(
        clippy::too_many_arguments,
        reason = "each kind of wait differs in one of them"
    )]
    fn wait_for<H: MaySleep, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        stand: Stand,
        deadline: Option<Ticks>,
        accept: Alerts,
        sleeps: Sleeps<H>,
        goes: Goes,
        veto: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<T::Want, E>,
    ) -> Result<Result<T::Got, Ended>, E> {
        let won = self.wait_among(at, me, stand, deadline, accept, sleeps, goes, &Nobody, veto)?;
        Ok(won.map(|won| match won {
            Won::This(got) => got,
            Won::Another(_) => stop("I3: a wait without a set was won by one of it"),
        }))
    }
    /// The same with a set beside the gate: the one body of every wait but [`wait_with_rearm`](Self::wait_with_rearm).
    #[expect(
        clippy::too_many_arguments,
        reason = "each kind of wait differs in one of them"
    )]
    fn wait_among<H: MaySleep, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        stand: Stand,
        deadline: Option<Ticks>,
        accept: Alerts,
        sleeps: Sleeps<H>,
        #[cfg_attr(
            not(carrick_planted),
            expect(unused_variables, reason = "no test wants anything here")
        )]
        goes: Goes,
        set: &impl Others<H, P>,
        veto: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<T::Want, E>,
    ) -> Result<Result<Won<T::Got>, Ended>, E> {
        // Then it goes on as if it had only been slow on its way here.
        #[cfg(carrick_planted)]
        let killed = goes == Goes::Late && P::stays_until_killed(at);
        #[cfg(carrick_planted)]
        let goes = if killed { Goes::AtOnce } else { goes };
        let place = pin!(Place::new());
        let place = place.as_ref();
        #[cfg(carrick_planted)]
        let mut saved = None;
        // 1. Look and queue, in one hold of the lock.
        let first: Result<First<T::Got>, E> = self.hold(at, |w, at| {
            let want = veto(&mut w.state, at)?;
            #[cfg(carrick_planted)]
            if killed && accept.both(Alerts::KILL).any() {
                return Ok(w.refuses(&self.shared, &want, Alerts::KILL));
            }
            // It would have gone on whatever it was told, so only a kill may end this wait.
            #[cfg(carrick_planted)]
            if goes == Goes::Late
                && !wrong!(NobodyQueuesLate)
                && w.may_go_from(stand, &self.shared, &want)
                && me.word().arm(accept.both(Alerts::KILL)).is_ok()
            {
                w.late = true;
                // SAFETY: as below.
                unsafe { w.stand_up(stand, self, &place, me.word(), want) };
                return Ok(First::Late);
            }
            if w.may_go_from(stand, &self.shared, &want) {
                #[cfg(test)]
                check(
                    stand == Stand::Beside || !w.overtakes(),
                    "I10: a newcomer overtook the first waiter",
                );
                return Ok(First::Go(w.state.take(&self.shared, &want)));
            }
            #[cfg(carrick_planted)]
            if wrong!(CheckThenEnrol) {
                saved = Some(want);
                return Ok(First::Refused(Alerts::NONE));
            }
            if let Err(due) = me.word().arm(accept) {
                return Ok(w.refuses(&self.shared, &want, due));
            }
            // SAFETY: it is pinned here, and we don't return before we have left the queue.
            unsafe { w.stand_up(stand, self, &place, me.word(), want) };
            Ok(First::Queued)
        });
        let first = match first {
            Ok(first) => first,
            Err(refused) => {
                set.forget(at);
                return Err(refused);
            }
        };
        #[cfg(carrick_planted)]
        let first = if wrong!(CheckThenEnrol)
            && let Some(want) = saved
        {
            self.hold(at, |w, _| {
                w.lawless = true;
                #[expect(clippy::let_underscore_must_use, reason = "that's the mistake")]
                let _ = me.word().arm(accept);
                // SAFETY: as above.
                unsafe { w.stand_up(stand, self, &place, me.word(), want) };
                First::Queued
            })
        } else {
            first
        };
        #[cfg(carrick_planted)]
        let first = match first {
            First::Late => {
                P::others_run(at);
                // Whoever had the lock meanwhile has let it go, or this does.
                self.hold(at, |_, _| {});
                // Or somebody else was faster, and from now on it waits as everybody does.
                me.word().accept_too(accept);
                First::Queued
            }
            first @ (First::Go(_) | First::Refused(_) | First::Queued) => first,
        };
        Ok(goes_on(at, me, deadline, sleeps, set, first, |at| {
            leaves(me, place, at)
        }))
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
                w.settle(&self.shared, at);
            }
            // Afterwards, whoever has been overlooked waits for something that isn't there any more.
            w.audit(&self.shared);
            clear(&mut w.state)
        })
    }
    /// Moves up to `n` of those whose want `pick` changes, in one hold however many wait, and says how many that were. Whoever has moved
    /// within this gate must not be picked again.
    #[cfg(test)]
    pub(crate) fn moves_some<H: Level>(
        &'static self,
        to: &'static Self,
        at: &mut At<'_, H>,
        n: u32,
        pick: impl Fn(&T::Want) -> Option<T::Want>,
    ) -> u32 {
        let mut left = ToFind { wakes: 0, moves: n };
        let walked = self.hold_two(to, at, u32::MAX, |both| {
            both.walk(Side::One, Begins::AtTheFront, &mut left, |_, want| {
                pick(want).map_or(Meets::NotThis, Meets::This)
            })
        });
        assert_eq!(walked, Walked::ToItsEnd);
        n - left.moves
    }
    /// Which one of two gates comes first, for whoever needs both. See [`Locked::hold_pair`](crate::Locked).
    pub(crate) fn before(&self, other: &Self) -> bool {
        self.inner.before(&other.inner)
    }
    /// Holds this gate and `other`, which may be the same. In this hold the caller may change both states, and [walk](Both::walk) along those who
    /// wait there. All walks together look at so many of them at most. Then the law holds for both gates, as after every hold.
    ///
    /// Both gates must be in a table that is never freed, and only threads may wait in them: moving an object stops the kernel.
    ///
    /// Bare: `looks` is a count of places.
    pub fn hold_two<H: Level, R>(
        &'static self,
        other: &'static Self,
        at: &mut At<'_, H>,
        looks: u32,
        f: impl FnOnce(&mut Both<'_, '_, T, L, P>) -> R,
    ) -> R {
        const {
            check(
                !T::EXTERNAL_RELEASE,
                "a pair hold doesn't support external release",
            );
            has_no_line::<T>()
        };
        self.inner.hold_pair(&other.inner, at, |a, mut b, at| {
            #[cfg(carrick_planted)]
            {
                a.catch_up(&self.shared, at);
                if let Some(b) = &mut b {
                    b.catch_up(&other.shared, at)
                }
            }
            let done = f(&mut Both {
                gates: [self, other],
                one: &mut *a,
                other: b.as_deref_mut(),
                at: &mut *at,
                looks,
                #[cfg(carrick_planted)]
                most: looks,
            });
            if !wrong!(TwoAreHeldWithoutLaw) {
                a.settle(&self.shared, at);
            }
            a.audit(&self.shared);
            if let Some(b) = b {
                if !wrong!(TwoAreHeldWithoutLaw) {
                    b.settle(&other.shared, at);
                }
                b.audit(&other.shared)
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
        const { no_clock::<T>() }
        node(owner).enrol::<O, H>(at, owner.clone(), self, want)
    }
    /// As [`Self::enrol`], but checks `keep(&state, &want)` under the gate's lock before
    /// inserting. If `keep` returns `false`, the node is not inserted and `false` is returned.
    pub fn enrol_if<O: Observer<T>, H: Level>(
        &self,
        at: &mut At<'_, H>,
        owner: &O::Ref,
        node: fn(&O) -> &Node<T, L, P>,
        want: T::Want,
        keep: impl FnOnce(&T, &T::Want) -> bool,
    ) -> bool {
        const { no_clock::<T>() }
        node(owner).enrol_if::<O, H>(at, owner.clone(), self, want, keep)
    }
    /// The node waits for nothing afterwards. If it was granted and [`Observer::granted`] hasn't
    /// been called yet, the result comes back here instead. One step decides which of the two gets
    /// it.
    ///
    /// After a `None`, one last `granted` may still be on its way on another CPU, even once the node
    /// has been enrolled again. So an object that enrols again must be able to tell which wait a
    /// call belongs to, by its `Got`. For a timer that's a time: [`Timed`].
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
        home.inner.hold(at, |w, at| node.check(w, home, at, out))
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
        self.inner
            .hold(at, |w, _| unsafe { w.look(&self.shared, place, out) })
    }

    /// For a thread that is armed already: claims it for this gate, or queues it. True if its wait
    /// is decided.
    ///
    /// # Safety
    /// The thread's word has [joined](Word::joins) the place, and the caller doesn't return before it has called `leave`.
    unsafe fn join<H: Level>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        source: Source,
        place: Pin<&Place<T, L, P>>,
        want: T::Want,
    ) -> bool {
        self.hold_raw(at, |w, at| {
            if !w.may_go(&self.shared, &want) {
                // SAFETY: it is pinned, and the caller's.
                let others =
                    unsafe { w.queue_up(self, &place, Who::Thread(me.word(), source), want) };
                if others && !wrong!(AWatchAsksNobody) {
                    w.settle(&self.shared, at)
                }
                return false;
            }
            place.move_to(self);
            if me.word().claim(source) {
                let got = w.state.take(&self.shared, &want);
                // SAFETY: it is in no queue, and it is this thread's own.
                unsafe { place.inner(|i| i.got = Some(got)) };
                if !wrong!(JoinWithoutLaw) {
                    w.settle(&self.shared, at);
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
    /// The last tick has left some who are due.
    has_a_rest: bool,
}
/// What a clock says after a [tick](Timers::tick).
#[must_use = "whoever is due and left behind goes only in another tick"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextTime {
    /// Nobody waits for a time here.
    Nobody,
    /// The earliest time that somebody waits for. It's still to come.
    At(Ticks),
    /// More of them are due than one hold lets go. Its CPU ticks again, and mustn't sleep before that.
    ARest,
}
impl Clock {
    pub const fn new(now: Ticks) -> Clock {
        Clock {
            now,
            has_a_rest: false,
        }
    }
}
impl State for Clock {
    type Shared = InOrder;
    type Want = Ticks;
    /// What this clock showed then. It's no earlier than the deadline.
    type Got = Ticks;
    const NAME: &'static str = "the clock";
    const TELLS_THE_TIME: bool = true;
    const ONLY_A_TICK_LETS_GO: bool = true;
    fn has_a_rest(&self) -> bool {
        self.has_a_rest
    }
    fn ready(&self, _: &InOrder, deadline: &Ticks) -> bool {
        self.now >= *deadline
    }
    fn take(&mut self, _: &InOrder, _: &Ticks) -> Ticks {
        self.now
    }
}
pub type Timers<P> = Gate<Clock, TimerL, P>;
impl<P: Platform> Waiting<Clock, TimerL, P> {
    /// The queue is sorted by deadline, so whoever is due stands in front, the earliest first.
    fn lets_some_go(&mut self, shared: &InOrder, at: &mut At<'_, TimerL>) -> NextTime {
        let some = if wrong!(ATickHasNoLimit) {
            usize::MAX
        } else {
            P::TIMES_IN_ONE_HOLD
        };
        for n in 0..=some {
            let Some(first) = self.queue.first() else {
                return NextTime::Nobody;
            };
            P::looks_at_one();
            // SAFETY: we hold the lock, and it is in our queue.
            let (_, when) = unsafe { first.waiter() };
            if !self.state.ready(shared, &when) {
                return NextTime::At(when);
            }
            if n < some {
                // SAFETY: it is in our queue. If it's an object's, nobody uses `first` after this.
                unsafe { self.goes(shared, at, first.into()) };
            }
        }
        NextTime::ARest
    }
}
/// An object that waits for a time, such as a timer whose end lets others go or runs a handler.
///
/// Programs may hear of that time from it, or see that it's over without any wait. So [`Self::owed`] hears of it first, and only then is the
/// object told. No page with the time is behind what the object says after that.
///
/// **The rule: it goes by the `now` that it's given, and by no counter of its own.** That moment is noted. The object may have been set again
/// since the clock called, so it compares its present time with `now`. If it read a counter itself, a late call for its old time could tell
/// of the new one, and nobody has noted that yet. A late call is no loss, because the new time has a call of its own.
pub trait Timed: Send + Sync + Sized + 'static {
    type P: Platform;
    /// As [`Observer::Ref`].
    type Ref: Keep<Self>;
    /// Of the container whose programs hear of this time. `None` if no program ever does.
    fn owed(&self) -> Option<&Owed<Self::P>>;
    /// As [`Observer::granted`]. `now` is noted.
    fn time_is_over(this: &Self::Ref, at: &mut At<'_, Drain>, now: Ticks);
}
impl<O: Timed> Observer<Clock> for O {
    type Ref = O::Ref;
    fn granted(this: &O::Ref, at: &mut At<'_, Drain>, now: Ticks) {
        let owed = this.owed().filter(|_| !wrong!(ATimerSaysNothing));
        if wrong!(ATimerNotesTooLate) {
            O::time_is_over(this, at, now);
            return owed.map_or((), |owed| owed.has_come(now));
        }
        if let Some(owed) = owed {
            owed.has_come(now)
        }
        O::time_is_over(this, at, now)
    }
}
/// Whoever waits for a time itself would hear that it has come, and nobody would note that: [`Owed`].
const fn no_clock<T: State>() {
    check(
        !T::TELLS_THE_TIME,
        "a thread waits for a time with a deadline, and an object with `enrol_timer`",
    )
}
impl<P: Platform> Timers<P> {
    /// As [`Gate::enrol`], for a time. Whoever takes the object back with [`Gate::withdraw`], and hears that its time was over, tells nobody
    /// so.
    pub fn enrol_timer<O: Timed<P = P>, H: Level>(
        &self,
        at: &mut At<'_, H>,
        owner: &O::Ref,
        node: fn(&O) -> &Node<Clock, TimerL, P>,
        deadline: Ticks,
    ) {
        node(owner).enrol::<O, H>(at, owner.clone(), self, deadline)
    }
    /// Does anybody wait for a time here? For whoever holds the one lock under every spinlock, and has to know that of another CPU's
    /// clock. It's true until that lock opens.
    ///
    /// # Safety
    /// The caller isn't in a hold of this clock.
    pub unsafe fn has_a_waiter<H: Spin>(&self, at: &At<'_, H>) -> bool {
        // SAFETY: the caller's.
        unsafe { self.inner.look_beside(at, |w| !w.queue.is_empty()) }
    }
    /// The first of those that are due by `now` are granted, [so many](Platform::TIMES_IN_ONE_HOLD) at most. It says what comes next, for this
    /// CPU's alarm. A thread that goes to sleep may add an earlier time, so ask again whenever one has.
    ///
    /// **What is due first goes first,** and equal times go as they came. Whoever joins the queue has a later time than all that are due, because
    /// whoever is due goes as it comes, and never stands in the queue. So those in front of each one that is due only get fewer, whatever others do.
    pub fn tick<H: Level>(&self, at: &mut At<'_, H>, now: Ticks) -> NextTime {
        #[cfg(carrick_planted)]
        if wrong!(TimerClaimsLate) {
            // Take the timer off the queue, and claim its thread once the lock is open.
            let due = self.hold(at, |w, _| {
                (w.state.now, w.lawless) = (now, true);
                let place = w.queue.first()?;
                // SAFETY: we hold the lock, and it is in our queue.
                unsafe {
                    w.queue.unlink(place, w.state.crowd());
                    Some(place.waiter().0)
                }
            });
            note!("a timer is off the queue, its thread not yet claimed");
            if let Some(Who::Thread(word, source)) = due {
                // SAFETY: the models keep their threads until the end.
                unsafe { (*word).claim(source) };
                crate::drain::queue_woken::<H, P>(at);
            }
            return NextTime::Nobody;
        }
        self.hold_raw(at, |w, at| {
            w.state.now = if wrong!(ClockGoesBack) {
                now
            } else {
                w.state.now.max(now)
            };
            let next = w.lets_some_go(&self.shared, at);
            w.state.has_a_rest = next == NextTime::ARest && !wrong!(ARestIsntNoted);
            next
        })
    }
}

fn sleep<H: MaySleep, P: Platform>(
    at: &mut At<'_, H>,
    me: &Current<'_, P>,
    deadline: Option<Ticks>,
    sleeps: Sleeps<H>,
) {
    let Some(deadline) = deadline else {
        return me.word().sleep(at, sleeps);
    };
    let clock = P::clock();
    let timer = pin!(Place::new());
    let timer = timer.as_ref();
    // SAFETY: we leave below.
    unsafe {
        me.word().joins(&timer);
        clock.join(at, me, Source::Clock, timer, deadline)
    };
    me.word().sleep(at, sleeps);
    #[cfg(carrick_planted)]
    if wrong!(LeavesThisCpusClock) {
        timer.move_to(P::clock())
    }
    if wrong!(AKilledSleeperLeavesItsTime) && me.word().alive().is_err() {
        return;
    }
    leaves(me, timer, at);
}

/// Leaves the place that this wait has joined last, and takes what it has got.
fn leaves<T: State, L: Spin, P: Platform, H: Level>(
    me: &Current<'_, P>,
    place: Pin<&Place<T, L, P>>,
    at: &mut At<'_, H>,
) -> Option<T::Got> {
    let got = leave(place, at);
    // SAFETY: we have just left its queue.
    unsafe { me.word().left(ptr::NonNull::from(place.get_ref())) };
    got
}

/// Unlinks it under the lock of the gate that it calls home, which a requeue may have changed.
pub(crate) fn leave<T: State, L: Spin, P: Platform, H: Level>(
    place: Pin<&Place<T, L, P>>,
    at: &mut At<'_, H>,
) -> Option<T::Got> {
    loop {
        let home = place.home();
        check(
            !home.is_null(),
            "I6: a place leaves a queue that it never joined",
        );
        // SAFETY: its thread borrows the gate that it joined. Requeue is only for gates that are
        // never freed, and so are clocks.
        let left = unsafe { &*home }.hold_raw(at, |w, at| {
            if place.home() != home && !wrong!(StaleHome) {
                return None;
            }
            // SAFETY: `home` is the gate whose lock we currently hold (checked above).
            let gate = unsafe { &*home };
            // SAFETY: we hold the lock of its home.
            let others_may_go = unsafe { w.gives_up(&gate.shared, &place) };
            if others_may_go && !wrong!(LeaveWithoutLaw) {
                w.settle(&gate.shared, at);
            }
            // SAFETY: we hold the lock of its home, and it is unlinked now.
            Some(unsafe { place.inner(|i| i.got.take()) })
        });
        if let Some(got) = left {
            return got;
        }
    }
}

/// Outcome of trying to re-arm a thread's word while its [`Place`] stays linked in its home gate.
enum Rearm<G> {
    Armed,
    Granted(G),
    Refused(Alerts),
}

/// Re-arms `me.word()` under `place.home()`'s lock (following any requeue) while `place` stays
/// linked in that gate's queue.
fn rearm_in_place<T: State, L: Spin, P: Platform, H: Level>(
    place: Pin<&Place<T, L, P>>,
    at: &mut At<'_, H>,
    me: &Current<'_, P>,
    accept: Alerts,
) -> Rearm<T::Got> {
    loop {
        let home = place.home();
        // SAFETY: as in `leave`.
        let step = unsafe { &*home }.hold_raw(at, |_, _| {
            if place.home() != home && !wrong!(StaleHome) {
                return None;
            }
            // SAFETY: we hold the lock of its home.
            let (linked, got) = (place.is_linked(), unsafe { place.inner(|i| i.got.take()) });
            if let Some(got) = got {
                return Some(Rearm::Granted(got));
            }
            if !linked {
                stop("I3: a re-arming waiter left its queue without a result");
            }
            match me.word().arm_again(accept) {
                Ok(()) => Some(Rearm::Armed),
                Err(due) => Some(Rearm::Refused(due)),
            }
        });
        if let Some(res) = step {
            return res;
        }
    }
}

/// What every wait does after the look at its own gate, if it has one. `own` leaves that gate's queue.
fn goes_on<H: MaySleep, P: Platform, G>(
    at: &mut At<'_, H>,
    me: &Current<'_, P>,
    deadline: Option<Ticks>,
    sleeps: Sleeps<H>,
    set: &impl Others<H, P>,
    first: First<G>,
    own: impl FnOnce(&mut At<'_, H>) -> Option<G>,
) -> Result<Won<G>, Ended> {
    match first {
        First::Go(got) => {
            set.forget(at);
            return Ok(Won::This(got));
        }
        // Linux's `ppoll` reports a ready descriptor even with a signal pending, and a gate of its own has been asked first too.
        First::Refused(due) => return set.look(at, me).map(Won::Another).ok_or(Ended::by(due)),
        First::Queued => {}
        #[cfg(carrick_planted)]
        First::Late => {}
    }
    // 2. Join the others.
    // SAFETY: we leave them below.
    let joined = unsafe { set.join(at, me) };
    // 3. Sleep until something has claimed the word.
    sleep(at, me, deadline, sleeps);
    // 4. Leave each queue and read its result, in one hold of its lock. The last one comes first.
    let another = set.leave(at, me, joined);
    let own = own(at);
    check(
        another.is_none() || own.is_none(),
        "I1: two gates won one wait",
    );
    let won = own.map(Won::This).or(another.map(Won::Another));
    end(me, won, deadline)
}

/// Its time is over. It notes that before anybody hears of it, or its page with the time could be behind: [`Owed`]. If something else has ended
/// the wait at the same moment, it hears nothing of a time, and has nothing to note.
fn timed_out<P: Platform>(me: &Current<'_, P>, deadline: Option<Ticks>) -> Ended {
    let deadline = must(deadline, "I3: timed out without a deadline");
    if !wrong!(WhoTimesOutSaysNothing) {
        me.has_come(deadline)
    }
    Ended::TimedOut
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
        Source::Clock => Err(timed_out(me, deadline)),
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
        const {
            no_clock::<T>();
            has_no_line::<T>();
            check(
                !T::FIFO && !T::SORTED,
                "whoever waits for several never hears of this one behind another who can't go yet",
            )
        };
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
    /// What a wait does with a watch of its set.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Joins {
        /// It queues unless there is something for it.
        Queues,
        /// It only looks, because this wait is over already.
        OnlyLooks,
    }
    pub trait Watched<P: Platform> {
        /// Forgets an old result, and joins. True if there is something for it.
        ///
        /// # Safety
        /// The thread leaves the place that its word has joined with this, before it returns.
        unsafe fn join(
            self: Pin<&Self>,
            at: &mut At<'_, ChangeL>,
            me: &Current<'_, P>,
            how: Joins,
        ) -> bool;
        /// Drops a result that nobody fetched.
        fn forget(self: Pin<&Self>);
        /// Leaves by itself, for a mistake that asks a set twice.
        #[cfg(carrick_planted)]
        fn leaves(self: Pin<&Self>, at: &mut At<'_, ChangeL>, me: &Current<'_, P>) -> bool;
    }
}
use sealed::Joins;
impl<T: State, L: Spin, P: Platform> sealed::Watched<P> for Watch<'_, T, L, P> {
    unsafe fn join(
        self: Pin<&Self>,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, P>,
        how: Joins,
    ) -> bool {
        let place = self.place();
        let forget = || {
            // SAFETY: no wait has it, so it's in no queue. And it belongs to this thread.
            unsafe { place.inner(|i| i.got = None) }
        };
        if wrong!(ASecondListingForgetsTheFirst) {
            forget()
        }
        // SAFETY: it's pinned, and the rest is the caller's.
        unsafe { me.word().joins(&place) };
        forget();
        if how == Joins::OnlyLooks {
            let got = self.gate.try_now(at, &self.want);
            let some = got.is_some();
            // SAFETY: it's in no queue.
            unsafe { place.inner(|i| i.got = got) };
            return some;
        }
        // SAFETY: the word has joined it, and the rest is the caller's.
        let ready = unsafe { self.gate.join(at, me, Source::Gate, place, self.want) };
        if ready && wrong!(AReadyWatchIsntRemembered) {
            // SAFETY: it never queued.
            unsafe { me.word().left(ptr::NonNull::from(place.get_ref())) }
        }
        ready
    }
    fn forget(self: Pin<&Self>) {
        let place = self.place();
        place.check_free();
        // SAFETY: as in `join`.
        unsafe { place.inner(|i| i.got = None) }
    }
    #[cfg(carrick_planted)]
    fn leaves(self: Pin<&Self>, at: &mut At<'_, ChangeL>, me: &Current<'_, P>) -> bool {
        leaves(me, self.place(), at).is_some()
    }
}

/// Several watches of one thread, all of them distinct. Whoever has many keeps them in one list with whatever else it knows of
/// each, and needs no second one that only points at them.
pub trait WatchSet<P: Platform> {
    /// `None` behind the last one, and only there.
    ///
    /// A wait asks for each of them once, from the first to the last. It leaves them without asking again.
    ///
    /// Bare: a place in the set, which only its owner knows how to read.
    fn nth(&self, n: usize) -> Option<Pin<&dyn Watched<P>>>;
}
/// A few, for [`wait_any`].
struct Few<'a, 'w, P: Platform>(&'a [Pin<&'w dyn Watched<P>>]);
impl<P: Platform> WatchSet<P> for Few<'_, '_, P> {
    fn nth(&self, n: usize) -> Option<Pin<&dyn Watched<P>>> {
        self.0.get(n).copied()
    }
}
/// One of two kinds of watch, for a list that has both.
pub enum Either<A, B> {
    This(A),
    That(B),
}
impl<A, B> Either<A, B> {
    fn watch<'a, P: Platform>(self: Pin<&'a Self>) -> Pin<&'a dyn Watched<P>>
    where
        A: Watched<P> + 'a,
        B: Watched<P> + 'a,
    {
        // SAFETY: whichever is there is pinned with it. Nobody moves it out, and `Either` has no `Drop` of its own.
        unsafe {
            match self.get_ref() {
                Either::This(a) => Pin::new_unchecked(a),
                Either::That(b) => Pin::new_unchecked(b),
            }
        }
    }
}
impl<P: Platform, A: Watched<P>, B: Watched<P>> Watched<P> for Either<A, B> {}
impl<P: Platform, A: Watched<P>, B: Watched<P>> sealed::Watched<P> for Either<A, B> {
    unsafe fn join(
        self: Pin<&Self>,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, P>,
        how: Joins,
    ) -> bool {
        // SAFETY: the caller's.
        unsafe { self.watch().join(at, me, how) }
    }
    fn forget(self: Pin<&Self>) {
        self.watch::<P>().forget()
    }
    #[cfg(carrick_planted)]
    fn leaves(self: Pin<&Self>, at: &mut At<'_, ChangeL>, me: &Current<'_, P>) -> bool {
        self.watch::<P>().leaves(at, me)
    }
}
/// What has ended a [`wait_or_any`](Gate::wait_or_any).
pub enum Won<G> {
    /// The gate itself, with its result.
    This(G),
    /// One of the set, which has kept its result.
    ///
    /// Bare: its place, as for [`WatchSet::nth`].
    Another(usize),
}

/// Waits for whichever comes first, and says which. It looks at every gate before it looks at the
/// alerts. Each [`Watch`] in `set` must be distinct: listing one twice stops the kernel.
pub fn wait_any<P: Platform>(
    at: &mut At<'_, Top>,
    me: &Current<'_, P>,
    set: &[Pin<&dyn Watched<P>>],
    until: Until,
) -> Result<usize, Ended> {
    wait_any_of(at, me, &Few(set), until)
}
/// The same for a set of any length. After every few (`A_FEW`) of them it lets others have the CPU.
///
/// Bare: a place in the set.
pub fn wait_any_of<P: Platform>(
    at: &mut At<'_, Top>,
    me: &Current<'_, P>,
    set: &dyn WatchSet<P>,
    until: Until,
) -> Result<usize, Ended> {
    let accept = if wrong!(AnyIgnoresAKill) {
        until.accept
    } else {
        until.accept.or(Alerts::KILL)
    };
    // It has no gate of its own to look at.
    let first = match me.word().arm(accept) {
        Ok(()) => First::<Infallible>::Queued,
        Err(due) => First::Refused(due),
    };
    let sleeps = at_many::<Top, P>();
    let won = goes_on(at, me, until.deadline, sleeps, &Among(set), first, |_| None)?;
    Ok(match won {
        Won::This(never) => match never {},
        Won::Another(nth) => nth,
    })
}

/// Whoever waits for several may sleep for long.
fn at_many<H: MayWaitForever, P: Platform>() -> Sleeps<H> {
    let sleeps = Sleeps::for_long::<P>();
    #[cfg(carrick_planted)]
    let sleeps = if wrong!(ASleepAtManyIsMarkedShort) {
        sleeps.marked_short()
    } else {
        sleeps
    };
    sleeps
}
/// What a wait has beside its own gate.
trait Others<H: MaySleep, P: Platform> {
    /// Drops every old result. No wait has any of them.
    fn forget(&self, at: &mut At<'_, H>);
    /// Asks each, without queueing, and says which was the first that had something.
    ///
    /// Bare: a place in the set.
    fn look(&self, at: &mut At<'_, H>, me: &Current<'_, P>) -> Option<usize>;
    /// Joins one after the other, until something has decided the wait. Says how many it has joined.
    ///
    /// Bare: a count of watches.
    ///
    /// # Safety
    /// The caller calls `leave` before it returns.
    unsafe fn join(&self, at: &mut At<'_, H>, me: &Current<'_, P>) -> usize;
    /// Leaves those that it has joined, and says which one has won.
    ///
    /// Bare: a count of watches, and a place in the set.
    fn leave(&self, at: &mut At<'_, H>, me: &Current<'_, P>, joined: usize) -> Option<usize>;
}
/// Nothing. Then a wait may begin wherever a thread may sleep.
struct Nobody;
impl<H: MaySleep, P: Platform> Others<H, P> for Nobody {
    fn forget(&self, _: &mut At<'_, H>) {}
    fn look(&self, _: &mut At<'_, H>, _: &Current<'_, P>) -> Option<usize> {
        None
    }
    unsafe fn join(&self, _: &mut At<'_, H>, _: &Current<'_, P>) -> usize {
        0
    }
    fn leave(&self, _: &mut At<'_, H>, _: &Current<'_, P>, _: usize) -> Option<usize> {
        None
    }
}
/// A set of watches.
struct Among<'a, P: Platform>(&'a dyn WatchSet<P>);
impl<P: Platform> Among<'_, P> {
    /// Goes through the whole set. As soon as one says that it decides, the others only forget what they have. Says how many were asked, and
    /// whether the last of them decided.
    fn walk(
        &self,
        at: &mut At<'_, ChangeL>,
        mut decides: impl FnMut(&mut At<'_, ChangeL>, Pin<&dyn Watched<P>>) -> bool,
    ) -> WentThrough {
        let (mut seen, mut asked, mut decided) = (0usize, 0usize, false);
        while let Some(watch) = self.0.nth(seen) {
            pauses_after::<P>(seen, at);
            seen = seen.saturating_add(1);
            if decided {
                watch.forget();
            } else {
                asked = seen;
                decided = decides(at, watch);
            }
        }
        WentThrough { asked, decided }
    }
}
impl<H: MayWaitForever, P: Platform> Others<H, P> for Among<'_, P> {
    fn forget(&self, at: &mut At<'_, H>) {
        self.walk(&mut at.lend(), |_, watch| {
            watch.forget();
            false
        });
    }
    fn look(&self, at: &mut At<'_, H>, me: &Current<'_, P>) -> Option<usize> {
        if wrong!(AnyRefusedBlind) {
            return None;
        }
        let looked = self.walk(&mut at.lend(), |at, watch| {
            // SAFETY: we free it below.
            unsafe { watch.join(at, me, Joins::OnlyLooks) }
        });
        for _ in 0..looked.asked {
            // SAFETY: it has only looked, so it's in no queue. The set is borrowed, so it's there.
            unsafe { me.word().left(must(me.word().last(), LOST)) }
        }
        looked.decided.then(|| looked.asked.saturating_sub(1))
    }
    unsafe fn join(&self, at: &mut At<'_, H>, me: &Current<'_, P>) -> usize {
        // If another one decides the wait, or a kill, it stops a little later.
        let joined = self.walk(&mut at.lend(), |at, watch| {
            // SAFETY: the caller leaves it.
            let ready = unsafe { watch.join(at, me, Joins::Queues) };
            ready || !me.word().waiting() || wrong!(OnlyTheFirstIsJoined)
        });
        joined.asked
    }
    /// It goes along the list that the thread's word has of its places, and never asks the set again: that could answer something else.
    fn leave(&self, at: &mut At<'_, H>, me: &Current<'_, P>, joined: usize) -> Option<usize> {
        let mut at = at.lend::<ChangeL>();
        let mut won = None;
        for left in 0..joined {
            pauses_after::<P>(left, &mut at);
            // The word has the last one first.
            let nth = if wrong!(TheWinnerIsCountedFromTheFront) {
                left
            } else {
                joined.saturating_sub(left).saturating_sub(1)
            };
            #[cfg(carrick_planted)]
            if wrong!(TheSetIsAskedAgain)
                && let Some(watch) = self.0.nth(nth)
            {
                if watch.leaves(&mut at, me) {
                    won = Some(nth)
                }
                continue;
            }
            let place = must(me.word().last(), LOST);
            // SAFETY: this thread has joined it, and the set is borrowed and its watches are pinned, so it's there.
            let has_won = unsafe {
                let has_won = place.as_ref().leave(&mut at);
                me.word().left(place);
                has_won
            };
            if has_won {
                check(won.is_none(), "I1: two gates won one wait");
                won = Some(nth);
                if wrong!(AnyStays) {
                    break;
                }
            }
        }
        won
    }
}
const LOST: &str = "I3: a wait has joined a place that its word doesn't know";
struct WentThrough {
    /// Bare: a count of watches.
    asked: usize,
    decided: bool,
}
/// So many watches go by, and then others may have the CPU.
///
/// Bare: a count.
const A_FEW: usize = if cfg!(test) { 1 } else { 64 };
/// Bare: how many watches have gone by.
fn pauses_after<P: Platform>(seen: usize, at: &mut At<'_, ChangeL>) {
    if seen > 0 && seen.is_multiple_of(A_FEW) && !wrong!(ALongWaitKeepsItsCpu) {
        P::pauses_in_a_wait(at)
    }
}
