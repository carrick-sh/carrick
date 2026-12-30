//! What a CPU still has to do for others: threads to queue, and objects to run.
use crate::{At, Drain, Level, MayAllocate, Platform, Prompt, check, wrong};
use core::{cell::Cell, ptr::NonNull};

/// The link, and what to do with whatever holds it.
pub struct Errand {
    /// Belongs to the list that the errand is on.
    pub next: Cell<Option<NonNull<Errand>>>,
    /// Called once for each `push`, on the CPU whose list it was, with no lock held. The errand is
    /// off the list by then, so `run` may free it, or let another CPU push it again.
    ///
    /// # Safety
    /// It gets the pointer that was given to [`DrainList::push`], and nobody else calls it.
    pub run: unsafe fn(NonNull<Errand>, &mut At<'_, Drain>),
}

/// Errands in the order they came.
struct Errands {
    first: Cell<Option<NonNull<Errand>>>,
    last: Cell<Option<NonNull<Errand>>>,
}
impl Errands {
    const fn new() -> Self {
        Errands {
            first: Cell::new(None),
            last: Cell::new(None),
        }
    }
    fn is_empty(&self) -> bool {
        self.first.get().is_none()
    }
    /// # Safety
    /// `errand` is on no list, and stays valid until its `run` is called.
    unsafe fn push(&self, errand: NonNull<Errand>) {
        // SAFETY: the caller's.
        unsafe { errand.as_ref() }.next.set(None);
        match self.last.replace(Some(errand)) {
            // SAFETY: it is on this list, so it is valid.
            Some(last) => unsafe { last.as_ref() }.next.set(Some(errand)),
            None => self.first.set(Some(errand)),
        }
    }
    /// Off the list before it runs: then it may join another CPU's, or be gone.
    fn pop(&self) -> Option<NonNull<Errand>> {
        let errand = self.first.get()?;
        // SAFETY: it is on this list, so it is valid.
        let next = unsafe { errand.as_ref() }.next.take();
        self.first.set(next);
        if next.is_none() {
            self.last.set(None)
        }
        Some(errand)
    }
    fn run(&self, at: &mut At<'_, Drain>) -> bool {
        let mut ran = false;
        #[cfg(carrick_planted)]
        while wrong!(NextReadLate)
            && let Some(errand) = self.first.get()
        {
            // SAFETY: none. That's the mistake.
            unsafe {
                (errand.as_ref().run)(errand, at);
                self.first.set(errand.as_ref().next.take());
            }
        }
        while let Some(errand) = self.pop() {
            // SAFETY: `push` was promised that it is valid until now, and it is on no list.
            unsafe { (errand.as_ref().run)(errand, at) };
            ran = true;
        }
        ran
    }
}

/// What one CPU has to do for others, soon. Nobody else touches it.
///
/// Threads that it has woken are queued when it opens its last spinlock. Granted objects, and objects
/// whose last reference went, run at its next drain point. Each is linked through itself, so adding
/// one never allocates.
pub struct DrainList {
    woken: Errands,
    errands: Errands,
    /// What the running thread still has to finish: [`Rest`].
    rest: Errands,
    /// At so many who wait at gates this drain has looked: [`may_look_at`](DrainList::may_look_at).
    has_looked_at: Cell<usize>,
    /// There may be errands, or a rest. Whoever falls asleep looks only at this.
    is_loose: Cell<bool>,
    /// What to do once there are no errands left.
    at_the_end: Cell<Option<AtTheEnd>>,
    enrolled: Cell<isize>,
}
/// In an object that ends in parts, for the parts after the first: [`DrainList::push_rest`].
#[repr(transparent)]
pub struct NextPart(Errand);
// SAFETY: it belongs to the thread that ends the object, and nobody else touches it.
unsafe impl Send for NextPart {}
// SAFETY: as above.
unsafe impl Sync for NextPart {}
impl NextPart {
    /// `run` is as [`Errand::run`].
    pub const fn new(run: unsafe fn(NonNull<Errand>, &mut At<'_, Drain>)) -> Self {
        NextPart(Errand {
            next: Cell::new(None),
            run,
        })
    }
}
/// What a thread has let go, and not finished yet. It belongs to that thread alone, wherever it runs.
#[must_use = "nobody else finishes it"]
pub struct Rest(Errands);
/// Called on the CPU whose list it was, with no lock held.
pub type AtTheEnd = fn(&mut At<'_, Drain>);
impl DrainList {
    pub const fn new() -> Self {
        DrainList {
            woken: Errands::new(),
            errands: Errands::new(),
            rest: Errands::new(),
            has_looked_at: Cell::new(0),
            is_loose: Cell::new(false),
            at_the_end: Cell::new(None),
            enrolled: Cell::new(0),
        }
    }
    /// # Safety
    /// `errand` is on no list, and stays valid until its `run` is called.
    pub unsafe fn push(&self, errand: NonNull<Errand>) {
        self.is_loose.set(true);
        // SAFETY: the caller's.
        unsafe { self.errands.push(errand) }
    }
    fn settles(&self) {
        self.is_loose
            .set(!self.errands.is_empty() || self.has_a_rest())
    }
    /// For whoever is about to [`push`](DrainList::push): the next time that this list is empty, `then` is called, once. True if
    /// nobody has asked for that since the last time. There is one such thing in a kernel, so nobody asks for another.
    pub fn at_the_end(&self, then: AtTheEnd) -> bool {
        self.at_the_end.replace(Some(then)).is_none()
    }
    /// For an errand that adds none: is it the last one? Then the caller does what was to come at the end, and nobody else will.
    pub fn is_the_end(&self) -> bool {
        self.errands.is_empty() && self.at_the_end.take().is_some()
    }
    /// Runs until the list is empty, with whatever the errands add to it. False if it was empty
    /// already.
    pub fn run(&self, at: &mut At<'_, Drain>) -> bool {
        #[cfg(carrick_planted)]
        if wrong!(DrainsOnce) {
            return take(&self.errands).run(at);
        }
        if wrong!(TheEndComesFirst)
            && let Some(then) = self.at_the_end.take()
        {
            then(at)
        }
        let ran = self.errands.run(at);
        while let Some(then) = self.at_the_end.take() {
            then(at);
            // It may have added some, and they may ask for the same.
            self.errands.run(at);
        }
        while wrong!(ADrainFinishesToo) && self.does_a_part(at) {}
        if !wrong!(ADrainNeverForgetsItsLooks) {
            self.has_looked_at.set(0)
        }
        if wrong!(ADrainForgetsTheRest) {
            self.is_loose.set(false)
        } else {
            self.settles()
        }
        ran
    }
    pub fn is_empty(&self) -> bool {
        self.errands.is_empty() && self.woken.is_empty()
    }
    /// Somebody changes a gate at a drain point, and wants to look at so many of those who wait there. This is how many they may: all looks since the
    /// list was empty count together.
    ///
    /// Bare: a count, and so is `portion`.
    pub(crate) fn may_look_at(&self, portion: usize) -> usize {
        portion.saturating_sub(self.has_looked_at.get())
    }
    /// Bare: a count.
    pub(crate) fn has_looked_at(&self, many: usize) {
        self.has_looked_at
            .set(self.has_looked_at.get().saturating_add(many))
    }
    /// A part of something is done, and there is more. The running thread [finishes] it before its call goes back, and before it sleeps
    /// for long.
    ///
    /// # Safety
    /// As for `push`.
    pub unsafe fn push_rest(&self, errand: NonNull<Errand>) {
        self.is_loose.set(true);
        // SAFETY: the caller's.
        unsafe { self.rest.push(errand) }
    }
    /// The next part of what the running thread has to finish. False if there was nothing. It may [put itself back](Self::push_rest).
    fn does_a_part(&self, at: &mut At<'_, Drain>) -> bool {
        let Some(errand) = self.rest.pop() else {
            return false;
        };
        self.settles();
        // SAFETY: `push_rest` was promised that it is valid until now, and it is on no list.
        unsafe { (errand.as_ref().run)(errand, at) };
        true
    }
    pub fn has_a_rest(&self) -> bool {
        !self.rest.is_empty()
    }
    /// For a thread that leaves this CPU. It takes this along on its own stack.
    pub fn takes_its_rest(&self) -> Rest {
        let rest = Rest(take(&self.rest));
        self.settles();
        rest
    }
    /// The same thread, wherever it goes on.
    pub fn has_its_rest_again(&self, rest: Rest) {
        check(!self.has_a_rest(), "REST: a thread left one behind");
        self.rest.first.set(rest.0.first.take());
        self.rest.last.set(rest.0.last.take());
        if !wrong!(ARestComesBackUnseen) {
            self.settles()
        }
    }
    /// Nothing is on its way here, and nobody has asked for anything [`at_the_end`](DrainList::at_the_end). It takes nothing.
    ///
    /// What the running thread has to [finish](finishes) isn't on its way: the thread has it, as it has all that it uses.
    pub fn is_over(&self) -> bool {
        let then = self.at_the_end.take();
        self.at_the_end.set(then);
        let is_over = self.errands.is_empty() && (then.is_none() || wrong!(OnlyErrandsAreOnTheWay));
        is_over && !(wrong!(ARestIsOnItsWay) && self.has_a_rest())
    }
    /// Nodes that were enrolled on this CPU, less those that were granted or withdrawn on it. The
    /// sum over all CPUs is how many nodes wait.
    pub fn enrolled(&self) -> isize {
        self.enrolled.get()
    }
    pub(crate) fn count(&self, by: isize) {
        self.enrolled.set(self.enrolled.get() + by)
    }
    /// # Safety
    /// As for `push`, and it is a thread that this CPU has just claimed.
    pub(crate) unsafe fn push_woken(&self, thread: NonNull<Errand>) {
        // SAFETY: the caller's.
        unsafe { self.woken.push(thread) }
    }
}
impl Default for DrainList {
    fn default() -> Self {
        Self::new()
    }
}
/// The whole list, which is empty afterwards.
fn take(list: &Errands) -> Errands {
    Errands {
        first: Cell::new(list.first.take()),
        last: Cell::new(list.last.take()),
    }
}

/// Queues the threads that this CPU has woken, unless it still holds a spinlock. Whatever opens the
/// last one calls this again.
pub(crate) fn queue_woken<H: Level, P: Platform>(at: &mut At<'_, H>) {
    if wrong!(WokenNeverQueued) {
        return;
    }
    if let Some(mut at) = at.unlocked() {
        // Taken whole: queueing one takes a lock, and so ends up here again.
        // SAFETY: `take` doesn't sleep.
        let woken = unsafe { P::drain_list(|list| take(&list.woken)) };
        woken.run(&mut at);
    }
}
/// How long a thread may sleep. Nobody outside this file can make one by hand: it's [`promptly`](Sleeps::promptly), which asks for a
/// [`Prompt`], or [`for_long`](Sleeps::for_long).
pub(crate) struct Sleeps<H: Level>(HowLong<H>);
enum HowLong<H: Level> {
    /// Until somebody gives back what they hold, and whoever holds it always does.
    Promptly,
    /// Perhaps for ever. This is [`finishes_until`], for whoever has something to finish.
    ForLong(fn(&mut At<'_, H>, &dyn Fn() -> Next) -> Went),
}
impl<H: Level> Sleeps<H> {
    /// What it sleeps for says that by its type.
    #[expect(
        clippy::extra_unused_type_parameters,
        reason = "that `T` is `Prompt` is all that it asks"
    )]
    pub(crate) const fn promptly<T: Prompt>() -> Self {
        Sleeps(HowLong::Promptly)
    }
    /// The mistake of a wait that isn't short.
    #[cfg(carrick_planted)]
    pub(crate) fn marked_short(self) -> Self {
        Sleeps(HowLong::Promptly)
    }
}
impl<H: MayAllocate> Sleeps<H> {
    /// Whoever finishes something [pauses](Platform::pauses_in_a_wait) in between, and with a space's list in hand nobody may.
    pub(crate) const fn for_long<P: Platform>() -> Self {
        Sleeps(HowLong::ForLong(finishes_until::<H, P>))
    }
}
/// Finishes what the running thread has let go, with a [pause](Platform::pauses_in_a_wait) after each part. A kill changes nothing: whoever is
/// killed finishes what it has let go, or nobody would.
///
/// **Who calls this?** Every long sleep does, just before the thread leaves its CPU. So does a kernel, before it goes back to a program and
/// before a thread leaves for good.
///
/// **How many parts there are has no limit here.** A part is short, and each one ends something and begins nothing new. So the last one comes.
///
/// **A thread that is about to sleep** stands in its queues meanwhile. If its wait is over after a part, it goes on with its call, and finishes the
/// others at the call's end or before its next long sleep. It does at least one part each time, so it comes to an end. One that is killed does
/// them all here, because it has nothing else to do.
pub fn finishes<H: MayAllocate, P: Platform>(at: &mut At<'_, H>) {
    // Nobody asks for its call here, so nothing is left.
    finishes_until::<H, P>(at, &|| Next::APart);
}
/// What a thread does after a part.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Next {
    APart,
    /// The wait that it was about to sleep in is over.
    ItsCall,
}
/// How a thread went through the door before a long sleep.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Went {
    /// It has done all its parts.
    WithNothing,
    /// Its wait was over after a part. It has the others still.
    ToItsCall,
}
fn finishes_until<H: MayAllocate, P: Platform>(
    at: &mut At<'_, H>,
    next: &dyn Fn() -> Next,
) -> Went {
    loop {
        // What a part has let go may be the last of something else, which ends in parts too.
        // SAFETY: an errand gets a token that can't sleep.
        unsafe { P::drain_list(|list| list.run(&mut at.lend())) };
        // SAFETY: as above.
        if !unsafe { P::drain_list(|list| list.does_a_part(&mut at.lend())) } {
            return Went::WithNothing;
        }
        P::pauses_in_a_wait(&mut at.lend());
        if next() == Next::ItsCall && !wrong!(AllPartsComeFirst) {
            return Went::ToItsCall;
        }
        if wrong!(ADoorForOnePart) {
            return Went::WithNothing;
        }
    }
}
/// Before a thread falls asleep. All that it has let go ends now, on its own stack: what that leaves for later is this thread's too, and
/// not its CPU's. With nothing in hand it looks at one word.
///
/// A short sleep may be between two parts of an end. A long one never is.
///
/// **Whether the wait is over is asked once, at the door.** What that said holds for the check too: a thread that has gone on with its call may be
/// killed right after that, and asking again would say something else.
pub(crate) fn nothing_is_left<H: Level, P: Platform>(
    at: &mut At<'_, H>,
    sleeps: Sleeps<H>,
    next: &dyn Fn() -> Next,
) {
    // SAFETY: looking doesn't sleep.
    let is_loose = unsafe { P::drain_list(|list| list.is_loose.get()) }
        || wrong!(EverySleepGoesThroughTheDoor);
    if !is_loose || wrong!(EndsAfterItsThreadHasGone) {
        return;
    }
    let door = match sleeps.0 {
        HowLong::ForLong(door) => Some(door),
        HowLong::Promptly => None,
    };
    let is_early = wrong!(TheDoorStandsBeforeTheDrain);
    if is_early && let Some(door) = door {
        // SAFETY: looking doesn't sleep.
        if unsafe { P::drain_list(DrainList::has_a_rest) } {
            door(at, next);
        }
    }
    // SAFETY: an errand gets a token that can't sleep.
    unsafe { P::drain_list(|list| list.run(&mut at.lend())) };
    let Some(door) = door else { return };
    let went = if is_early {
        Went::WithNothing
    } else {
        door(at, next)
    };
    let goes_on = if wrong!(TheDoorIsAskedTwice) {
        next() == Next::ItsCall
    } else {
        went == Went::ToItsCall
    };
    // SAFETY: looking doesn't sleep.
    let has_a_rest = unsafe { P::drain_list(DrainList::has_a_rest) };
    check(
        !has_a_rest || goes_on,
        "REST: a thread goes to sleep, and has something to finish",
    )
}
/// Before a thread leaves its CPU.
pub(crate) fn nothing_woken<P: Platform>() {
    // SAFETY: looking doesn't sleep.
    let none = unsafe { P::drain_list(|list| list.woken.is_empty()) };
    check(none, "I5: a woken thread was never queued")
}
