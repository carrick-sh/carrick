//! What everybody may see of something that can be watched: `SLICE5.md`, 5.7, and the page on #5179.
//!
//! **A thing's state stays where it is,** with its lock and with whoever takes something from it. [`Shown`] is a copy for those who only look. The
//! thing makes the next one in the hold that changes it ([`Shown::becomes`]), and shows it after that hold ([`Watching`]). Two CPUs may come in the
//! wrong order then. So each change has a version, and an older one changes nothing.
//!
//! **Whoever looks asks the thing itself,** under its lock, and then shows what they have read before they sleep. So nobody hears an old answer
//! after a newer one.
//!
//! **Each hold looks at 64 who wait.** If there are more, whoever has changed the thing goes on, with a pause before each hold. At a drain point
//! nobody may pause. There the rest goes to a thread of the kernel's own, which does nothing else: [`Rests`].
use crate::{
    AllHaveLeft, AllIdle, Finding,
    drain::finishes,
    lookout::{Awaits, Sight, There, Times},
};
use carrick_mem::{Pool, Pooled, Ref, Sys, TakeError};
use carrick_sync::{
    At, Current, Drain, DrainList, Ended, Gate, InRounds, Keep, Left, Level, MayAllocate,
    MayWaitForever, Node, ObjectL, Observer, OnlyLooks, Round, Rounds, State, Until, Watch,
};
use carrick_wire::{check, must, wrong};
use core::{cell::Cell, fmt::Debug, marker::PhantomData, ptr::NonNull};

/// What can be there: a small set of flags of the thing's own, such as "bytes" and "the others have gone".
pub trait Says: Copy + PartialEq + Debug + Send + Sync + 'static {
    const NOTHING: Self;
    /// What is in both.
    fn and(self, other: Self) -> Self;
    /// What is in this one, and not in the other.
    fn without(self, other: Self) -> Self;
}
/// Each change of a thing has one, and it only grows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Version(u64);

/// What is there, how often something has come, and from which change that is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown<W> {
    is: W,
    news: Times,
    version: Version,
}
/// Whether something has come although it looks as before, such as more bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Comes {
    Nothing,
    More,
}
impl<W: Says> Shown<W> {
    /// Of a new thing. What is there from the start isn't news.
    pub const fn new(is: W) -> Self {
        Shown {
            is,
            news: Times::NEVER,
            version: Version(0),
        }
    }
    pub fn is(&self) -> W {
        self.is
    }
    pub fn news(&self) -> Times {
        self.news
    }
    /// What it says of what counts.
    pub fn sight(&self, counts: W) -> Sight {
        let counts = if wrong!(WhatDoesntCountEndsAWait) {
            self.is
        } else {
            self.is.and(counts)
        };
        Sight {
            there: There::from(counts != W::NOTHING),
            news: self.news,
        }
    }
    /// The thing has changed, in the hold that this is called in. `Some` is what has to be [shown](Watching::shows) after that hold, and `None` if
    /// it's no change for anybody.
    ///
    /// **Each flag that wasn't there before is news by itself,** also if something else was there already, such as the end behind some bytes. So a
    /// thing can't forget to say so. Only it knows if [more](Comes::More) has come of what was there already.
    #[must_use = "nobody hears of it before it's shown"]
    pub fn becomes(&mut self, is: W, comes: Comes) -> Option<Shown<W>> {
        let is_new = is.without(self.is) != W::NOTHING;
        let is_missed = if wrong!(TheEndBehindBytesIsNoNews) {
            self.is != W::NOTHING
        } else {
            wrong!(SomethingNewIsNoNews)
        };
        let is_news = is_new && !is_missed || comes == Comes::More;
        if is == self.is && !is_news {
            return None;
        }
        self.is = is;
        if is_news {
            self.news.once_more()
        }
        self.version = Version(self.version.0.wrapping_add(1));
        Some(*self)
    }
}

/// What somebody waits for: until when, and what counts for them.
#[derive(Clone, Copy, Debug)]
pub struct Wants<W> {
    pub counts: W,
    pub until: Awaits,
}
impl<W: Says> Wants<W> {
    /// The only one who says so: for the gate, and for whoever has just asked the thing.
    pub fn is_met(self, by: &Shown<W>) -> bool {
        self.until.is_met(by.sight(self.counts))
    }
}
impl<W: Says> State for Shown<W> {
    type Shared = Rounds;
    type Want = Wants<W>;
    /// As it was when the wait was over. It's old already: whoever needs to know asks the thing.
    type Got = ();
    const NAME: &'static str = "what is shown of a thing";
    fn ready(&self, _: &Rounds, wants: &Wants<W>) -> bool {
        wants.is_met(self)
    }
    fn take(&mut self, _: &Rounds, _: &Wants<W>) {}
}
impl<W: Says> InRounds for Shown<W> {
    const A_PORTION: usize = if cfg!(test) {
        1
    } else {
        carrick_sync::A_PORTION
    };
}
impl<W: Says> OnlyLooks for Shown<W> {}

/// Where whoever watches a thing waits. A thing has one for each of its sides, and it's an object of its own: the thing may go while there is
/// still a rest here.
#[repr(C)]
pub struct Watching<W: Says, S: Sys> {
    /// The first field, because the list of [`Rests`] knows only this.
    link: Link<S>,
    shown: Gate<Shown<W>, ObjectL, S>,
    rests: &'static Rests<S>,
}
impl<W: Says, S: Sys> Pooled for Watching<W, S> {
    /// Nobody waits here any more, so its rest is nobody's.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if self.link.was_ever_on.get() && !wrong!(TheListKeepsWhatHasGone) {
            let link = NonNull::from(&*self).cast();
            // SAFETY: it has been on this list, and on no other one.
            self.rests
                .line
                .with(at, |line, _| unsafe { line.remove(link) })
        }
    }
}
impl<W: Says, S: Sys> Watching<W, S> {
    /// `is` is what the thing has at first.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static Pool<Self>,
        rests: &'static Rests<S>,
        is: Shown<W>,
    ) -> Result<Ref<Self>, TakeError> {
        let new = Watching {
            link: Link {
                before: Cell::new(None),
                next: Cell::new(None),
                is_on: Cell::new(false),
                was_ever_on: Cell::new(false),
                counts: Self::counts,
                looks: Self::looks_on,
                platform: PhantomData,
            },
            shown: Gate::new(is),
            rests,
        };
        Ref::new(at, from, new)
    }
    /// Shows what the thing has become, or what somebody has just read of it. All who wait for that hear of it before this is over. A kill
    /// changes nothing.
    pub fn shows<H: MayAllocate>(&self, at: &mut At<'_, H>, now: Shown<W>) {
        let first = self.shows_a_few(at, now);
        self.goes_on(at, first)
    }
    /// The first hold of that alone, for whoever may pause only later. Then they [go on](Self::goes_on).
    pub fn shows_a_few<H: Level>(&self, at: &mut At<'_, H>, now: Shown<W>) -> Round {
        self.shown.changes(at, |shown| shown.takes(now))
    }
    pub fn goes_on<H: MayAllocate>(&self, at: &mut At<'_, H>, round: Round) {
        self.shown.goes_on(at, round)
    }
    /// The same for whoever can't pause: at a drain point, whoever runs there, or in a hold of something else. So whoever is left is for the kernel's
    /// thread.
    ///
    /// The first one looks at a few, and marks that for its CPU. **Only the next drain takes the mark back.** In a hold it's the drain after that, so
    /// until then every other change here is for the thread too.
    pub fn shows_without_a_pause<H: Level>(this: &Ref<Self>, at: &mut At<'_, H>, now: Shown<W>) {
        let left = (this.shown).changes_at_a_drain(at, |shown| shown.takes(now));
        if left == Left::Some && !wrong!(TheListIsForgotten) {
            Rests::add(this, at, By::AChange)
        }
    }
    /// For somebody who has asked the thing, and `read` says that `wants` isn't met. Sleeps until it is. That may be over by the time that this
    /// returns, so they ask the thing again.
    ///
    /// Something older may stand here still, because whoever has changed the thing is on the way. It would end this wait at once, and again and
    /// again until they come. So `read` is shown first.
    pub fn sleeps<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        read: Shown<W>,
        wants: Wants<W>,
        until: Until,
    ) -> Result<(), Ended> {
        if !wrong!(WhoeverLooksLeavesTheOldOne) {
            self.shows(at, read)
        }
        self.shown.wait(at, me, wants, until)
    }
    /// What everybody may see at this moment. Whoever changes the thing may be on the way.
    pub fn reads<H: Level>(&self, at: &mut At<'_, H>) -> Shown<W> {
        self.shown.reads(at)
    }
    /// One of several that somebody waits for.
    pub fn watch<'a>(
        &'a self,
        me: &Current<'a, S>,
        wants: Wants<W>,
    ) -> Watch<'a, Shown<W>, ObjectL, S> {
        Watch::new(&self.shown, me, wants)
    }
    /// For an object that has asked the thing, and `read` is what that said: what it says of what counts. The object [waits](Self::enrol) then if
    /// that isn't enough.
    ///
    /// As for [`sleeps`](Self::sleeps), `read` is shown first. If something older stood here, the object would hear of it at once, ask, and wait
    /// again, for as long as whoever has changed the thing is on the way. This runs in a hold, so whoever is left is for the kernel's thread.
    pub fn looks<H: Level>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        read: Shown<W>,
        counts: W,
    ) -> Sight {
        if !wrong!(AnObjectLeavesTheOldOne) {
            Self::shows_without_a_pause(this, at, read)
        }
        read.sight(counts)
    }
    /// Shows [the idle check](AllIdle::look) the place of an object that waits here.
    pub fn audit(
        &self,
        idle: &mut AllIdle<'_, S>,
        node: &Node<Shown<W>, ObjectL, S>,
    ) -> Result<(), Finding> {
        idle.look(&self.shown, node)
    }
    /// An object waits here, without a thread.
    pub fn enrol<H: Level, O: Observer<Shown<W>>>(
        &self,
        at: &mut At<'_, H>,
        of: &O::Ref,
        node: fn(&O) -> &Node<Shown<W>, ObjectL, S>,
        wants: Wants<W>,
    ) {
        self.shown.enrol(at, of, node, wants)
    }
    pub fn withdraw<H: Level>(&self, at: &mut At<'_, H>, node: &Node<Shown<W>, ObjectL, S>) {
        self.shown.withdraw(at, node);
    }
    /// One more count, for a turn. False if the last one has gone.
    ///
    /// # Safety
    /// `link` is that of a `Self` which is on the list, and the caller has the list's lock.
    unsafe fn counts(link: NonNull<Link<S>>) -> bool {
        // SAFETY: the caller's. It leaves the list before its `last` is over, and for that it needs the lock.
        let this: Option<Ref<Self>> = unsafe { Ref::if_it_lives(link.cast()) };
        this.map(Keep::into_raw).is_some()
    }
    /// The kernel's thread has taken this from the list, with a count of its own.
    ///
    /// # Safety
    /// `link` is that of a `Self`, and [`counts`](Self::counts) has said yes, once for each time.
    unsafe fn looks_on(link: NonNull<Link<S>>, at: &mut At<'_, Drain>) {
        // SAFETY: the caller's. The link is the first field, and the pointer is the whole object's.
        let this: Ref<Self> = unsafe { Keep::from_raw(link.cast()) };
        if this.shown.looks_on(at) == Left::Some {
            Rests::add(&this, at, By::ATurn)
        }
    }
}
impl<W: Says> Shown<W> {
    /// Older ones change nothing. Neither does the same: somebody who looked has shown it already.
    fn takes(&mut self, now: Shown<W>) {
        if now.version > self.version || wrong!(AnOlderOneIsShown) {
            let news = self.news;
            *self = now;
            if wrong!(AnOlderOneLosesItsNews) {
                self.news = news;
                self.news.once_more()
            }
        }
    }
}

/// For the list. All of it belongs to whoever has the list's lock.
struct Link<S: Sys> {
    before: Cell<Option<NonNull<Link<S>>>>,
    next: Cell<Option<NonNull<Link<S>>>>,
    is_on: Cell<bool>,
    /// It never goes back. So a thing's end reads this without the lock: whoever wrote it had a count, and the last one has gone.
    was_ever_on: Cell<bool>,
    counts: unsafe fn(NonNull<Link<S>>) -> bool,
    looks: unsafe fn(NonNull<Link<S>>, &mut At<'_, Drain>),
    platform: PhantomData<fn() -> S>,
}
// SAFETY: only whoever has the lock of `Rests` uses what is in it, but for the two functions, which never change, and `was_ever_on`, which says why.
unsafe impl<S: Sys> Send for Link<S> {}
// SAFETY: as above.
unsafe impl<S: Sys> Sync for Link<S> {}

/// The things where some who wait are left after a change at a drain point, in the order in which they came. There is one for a kernel, and one
/// thread that [goes round](Self::goes_round).
///
/// **Each has one turn, and then it goes to the end.** So whoever waits here waits for one hold of each other thing, and not for all of its rest. A
/// thing is on it once. If it changes during its own turn, it goes to the end like any other.
///
/// **The list counts nothing.** Whoever waits for a thing has a count on it. So a thing that ends has nobody left to tell, and takes itself off the
/// list. If the list had a count, that could be the last one, and memory that nobody uses would wait for this thread's turn. The thread has one
/// only during a turn, with its CPU.
pub struct Rests<S: Sys> {
    line: Gate<Line<S>, ObjectL, S>,
}
struct Line<S: Sys> {
    first: Option<NonNull<Link<S>>>,
    last: Option<NonNull<Link<S>>>,
    /// Nothing comes any more, and the thread goes once nothing is left.
    is_over: bool,
}
// SAFETY: what it points at leaves it before it goes, and only whoever has the lock goes there.
unsafe impl<S: Sys> Send for Line<S> {}
/// The next one, for the thread, with a count for its turn.
struct Next<S: Sys>(NonNull<Link<S>>);
impl<S: Sys> Next<S> {
    fn has_its_turn(self, at: &mut At<'_, Drain>) {
        let Next(link) = self;
        // SAFETY: it has just come from the list, with a count.
        unsafe { (link.as_ref().looks)(link, at) }
    }
}
impl<S: Sys> Line<S> {
    /// Makes `next` come right behind `before`. `None` is an end of the list.
    ///
    /// # Safety
    /// Both are on this list, or are just coming to it.
    unsafe fn joins(&mut self, before: Option<NonNull<Link<S>>>, next: Option<NonNull<Link<S>>>) {
        match before {
            // SAFETY: the caller's.
            Some(before) => unsafe { before.as_ref() }.next.set(next),
            None => self.first = next,
        }
        match next {
            // SAFETY: the caller's.
            Some(next) => unsafe { next.as_ref() }.before.set(before),
            None => self.last = before,
        }
    }
    /// # Safety
    /// `link` is on no list, and leaves this one before it goes.
    unsafe fn push(&mut self, link: NonNull<Link<S>>) {
        // SAFETY: the caller's.
        let new = unsafe { link.as_ref() };
        new.is_on.set(true);
        new.was_ever_on.set(true);
        let (before, next) = if wrong!(OneThingAtATime) {
            (None, self.first)
        } else {
            (self.last, None)
        };
        // SAFETY: the two ends of the list, and the one that comes.
        unsafe {
            self.joins(before, Some(link));
            self.joins(Some(link), next)
        }
    }
    /// # Safety
    /// `link` has been on this list, and on no other one.
    unsafe fn remove(&mut self, link: NonNull<Link<S>>) {
        // SAFETY: the caller's.
        let old = unsafe { link.as_ref() };
        if !old.is_on.replace(false) {
            return;
        }
        let (before, next) = (old.before.take(), old.next.take());
        // SAFETY: they were its neighbours.
        unsafe { self.joins(before, next) }
    }
    /// The first one that still lives. One that ends just now leaves by itself, or has left the way here.
    fn pop(&mut self) -> Option<Next<S>> {
        while let Some(first) = self.first {
            // SAFETY: it's on the list, and we have its lock.
            let lives = unsafe {
                let lives = (first.as_ref().counts)(first);
                self.remove(first);
                lives
            };
            if lives {
                return Some(Next(first));
            }
        }
        None
    }
}
impl<S: Sys> State for Line<S> {
    type Shared = ();
    type Want = ();
    type Got = Told;
    const NAME: &'static str = "things where somebody hasn't looked yet";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.first.is_some() || self.is_over
    }
    /// It takes nothing off the list. Whoever hears this may get a CPU only later, and would have a count until then.
    fn take(&mut self, _: &(), _: &()) -> Told {
        if self.first.is_some() {
            Told::SomethingIsThere
        } else {
            Told::ItsOver
        }
    }
}
/// What the kernel's thread hears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    SomethingIsThere,
    ItsOver,
}
/// Who puts a thing on the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    /// Somebody waits for it who has yet to hear.
    AChange,
    /// The kernel's thread itself, which goes only once the list is empty.
    ATurn,
}
impl<S: Sys> Default for Rests<S> {
    fn default() -> Self {
        Rests {
            line: Gate::new(Line {
                first: None,
                last: None,
                is_over: false,
            }),
        }
    }
}
impl<S: Sys> Rests<S> {
    fn add<W: Says, H: Level>(of: &Ref<Watching<W, S>>, at: &mut At<'_, H>, by: By) {
        of.rests.line.with(at, |line, _| {
            let is_late = line.is_over && by == By::AChange;
            check(
                !is_late,
                "LEAVE: somebody still waits for a thing, and all have left",
            );
            if of.link.is_on.get() && !wrong!(ItIsInTheListTwice) {
                return;
            }
            if wrong!(TheListHasACount) {
                Keep::into_raw(of.clone());
            }
            // SAFETY: it's on no list. Its `last` takes it off this one.
            unsafe { line.push(NonNull::from(&**of).cast()) }
        });
    }
    /// What the kernel's thread does, until the list [is over](Self::is_over).
    pub fn goes_round<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>) {
        loop {
            let told = self.line.wait(at, me, (), Until::default());
            match must(told.ok(), "nobody ends the kernel's own thread") {
                Told::ItsOver => return,
                Told::SomethingIsThere => {}
            }
            self.has_a_turn(&mut at.lend());
            S::pauses_in_a_wait(&mut at.lend());
            // Its turn may have let go of something that ends in parts, and with a list that is never empty it doesn't sleep.
            // SAFETY: looking doesn't sleep.
            if unsafe { S::drain_list(DrainList::has_a_rest) } {
                finishes::<S>(&mut at.lend())
            }
        }
    }
    /// One turn, if anything is on the list. False if nothing is: it may have gone meanwhile.
    /// Public only for a scenario outside this crate that has no kernel's thread.
    #[doc(hidden)]
    pub fn has_a_turn(&self, at: &mut At<'_, Drain>) -> bool {
        let next = self.line.with(at, |line, _| line.pop());
        next.map(|next| next.has_its_turn(at)).is_some()
    }
    /// The machine stops. The thread does what is left, and goes. Whoever still leaves may put something on the list, and nobody would be there for it.
    /// So this comes after the last one, and not before.
    pub fn is_over<H: Level>(&self, at: &mut At<'_, H>, _: AllHaveLeft) {
        self.line.with(at, |line, _| line.is_over = true)
    }
    /// Nobody is left anywhere. That's so whenever all CPUs are idle.
    pub fn is_empty<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.line.with(at, |line, _| line.first.is_none())
    }
}
