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
use crate::lookout::{Awaits, There, Times};
use carrick_mem::{Pool, Pooled, Ref, Sys, TakeError};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, InRounds, Keep, Left, Level, MayAllocate, MayWaitForever,
    Node, ObjectL, Observer, OnlyLooks, Round, Rounds, State, Until, Watch,
};
use carrick_wire::wrong;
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
    /// How often something has come, if anything is there that counts.
    pub fn news_of(&self, counts: W) -> Option<Times> {
        (self.is.and(counts) != W::NOTHING).then_some(self.news)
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
        let counts = if wrong!(WhatDoesntCountEndsAWait) {
            by.is
        } else {
            by.is.and(self.counts)
        };
        let there = There::from(counts != W::NOTHING);
        self.until.is_met(there, by.news)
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
    fn last(&mut self, _: &mut At<'_, Drain>) {}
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
                next: Cell::new(None),
                is_on: Cell::new(false),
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
    /// The same at a drain point, whoever runs there. Nobody can pause, so whoever is left is for the kernel's thread.
    pub fn shows_at_a_drain(this: &Ref<Self>, at: &mut At<'_, Drain>, now: Shown<W>) {
        let left = (this.shown).changes_at_a_drain(at, |shown| shown.takes(now));
        if left == Left::Some && !wrong!(TheListIsForgotten) {
            Rests::add(this, at)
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
    /// The kernel's thread has taken this from the list, with the list's count.
    ///
    /// # Safety
    /// `link` is that of a `Self`, from [`Rests::add`], and this is called once for each time.
    unsafe fn looks_on(link: NonNull<Link<S>>, at: &mut At<'_, Drain>) {
        // SAFETY: the caller's. The link is the first field, and the pointer is the whole object's.
        let this: Ref<Self> = unsafe { Keep::from_raw(link.cast()) };
        if this.shown.looks_on(at) == Left::Some {
            Rests::add(&this, at)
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
    next: Cell<Option<NonNull<Link<S>>>>,
    is_on: Cell<bool>,
    looks: unsafe fn(NonNull<Link<S>>, &mut At<'_, Drain>),
    platform: PhantomData<fn() -> S>,
}
// SAFETY: only whoever has the lock of `Rests` uses what is in it, but for `looks`, which never changes.
unsafe impl<S: Sys> Send for Link<S> {}
// SAFETY: as above.
unsafe impl<S: Sys> Sync for Link<S> {}

/// The things where some who wait are left after a change at a drain point, in the order in which they came. There is one for a kernel, and one
/// thread that [goes round](Self::goes_round).
///
/// **Each has one turn, and then it goes to the end.** So whoever waits here waits for one hold of each other thing, and not for all of its rest. A
/// thing is on it once, and with a count of its own.
pub struct Rests<S: Sys> {
    line: Gate<Line<S>, ObjectL, S>,
}
struct Line<S: Sys> {
    first: Option<NonNull<Link<S>>>,
    last: Option<NonNull<Link<S>>>,
    /// Nothing comes any more, and the thread goes once nothing is left.
    is_over: bool,
}
// SAFETY: what it points at has a count of the list's, and only whoever has the lock goes there.
unsafe impl<S: Sys> Send for Line<S> {}
/// The next one, for the thread. It has the list's count.
struct Next<S: Sys>(NonNull<Link<S>>);
// SAFETY: as `Line`.
unsafe impl<S: Sys> Send for Next<S> {}
impl<S: Sys> Next<S> {
    fn has_its_turn(self, at: &mut At<'_, Drain>) {
        let Next(link) = self;
        // SAFETY: it has just come from the list, with the list's count.
        unsafe { (link.as_ref().looks)(link, at) }
    }
}
impl<S: Sys> Line<S> {
    /// # Safety
    /// `link` has a count, and is on no list.
    unsafe fn push(&mut self, link: NonNull<Link<S>>) {
        // SAFETY: the caller's.
        let new = unsafe { link.as_ref() };
        new.is_on.set(true);
        if wrong!(OneThingAtATime) {
            new.next.set(self.first.replace(link));
            self.last = self.last.or(Some(link));
            return;
        }
        new.next.set(None);
        match self.last.replace(link) {
            // SAFETY: it's on the list, with a count.
            Some(last) => unsafe { last.as_ref() }.next.set(Some(link)),
            None => self.first = Some(link),
        }
    }
    fn pop(&mut self) -> Option<Next<S>> {
        let first = self.first?;
        // SAFETY: it's on the list, with a count.
        let link = unsafe { first.as_ref() };
        self.first = link.next.take();
        if self.first.is_none() {
            self.last = None
        }
        link.is_on.set(false);
        Some(Next(first))
    }
}
impl<S: Sys> State for Line<S> {
    type Shared = ();
    type Want = ();
    /// `None` once it's over.
    type Got = Option<Next<S>>;
    const NAME: &'static str = "things where somebody hasn't looked yet";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.first.is_some() || self.is_over
    }
    fn take(&mut self, _: &(), _: &()) -> Option<Next<S>> {
        self.pop()
    }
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
    fn add<W: Says>(of: &Ref<Watching<W, S>>, at: &mut At<'_, Drain>) {
        // It's dropped after the hold if the thing is on the list already.
        let mut count = Some(of.clone());
        of.rests.line.with(at, |line, _| {
            if of.link.is_on.get() && !wrong!(ItIsInTheListTwice) {
                return;
            }
            if wrong!(TheListHoldsNobody) {
                // SAFETY: none. That's the mistake.
                return unsafe { line.push(NonNull::from(&**of).cast()) };
            }
            if let Some(count) = count.take() {
                // SAFETY: that is its count, and it's on no list.
                unsafe { line.push(Keep::into_raw(count).cast()) }
            }
        });
    }
    /// What the kernel's thread does, until the list [is over](Self::is_over).
    pub fn goes_round<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>) {
        while let Ok(Some(next)) = self.line.wait(at, me, (), Until::default()) {
            next.has_its_turn(&mut at.lend());
            S::pauses_in_a_wait(&mut at.lend())
        }
    }
    /// The machine stops. The thread does what is left, and goes.
    pub fn is_over<H: Level>(&self, at: &mut At<'_, H>) {
        self.line.with(at, |line, _| line.is_over = true)
    }
    /// For a model without that thread: one turn, if anything is on the list. False if nothing is.
    #[cfg(test)]
    pub fn has_a_turn(&self, at: &mut At<'_, Drain>) -> bool {
        let next = self.line.with(at, |line, _| line.pop());
        next.map(|next| next.has_its_turn(at)).is_some()
    }
    /// Nobody is left anywhere. That's so whenever all CPUs are idle.
    pub fn is_empty<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.line.with(at, |line, _| line.first.is_none())
    }
}
