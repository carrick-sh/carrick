//! What a CPU still has to do for others: threads to queue, and objects to run.
use crate::{At, Drain, Level, Platform, check, wrong};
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
    /// What to do once there are no errands left.
    at_the_end: Cell<Option<AtTheEnd>>,
    enrolled: Cell<isize>,
}
/// Called on the CPU whose list it was, with no lock held.
pub type AtTheEnd = fn(&mut At<'_, Drain>);
impl DrainList {
    pub const fn new() -> Self {
        DrainList {
            woken: Errands::new(),
            errands: Errands::new(),
            at_the_end: Cell::new(None),
            enrolled: Cell::new(0),
        }
    }
    /// # Safety
    /// `errand` is on no list, and stays valid until its `run` is called.
    pub unsafe fn push(&self, errand: NonNull<Errand>) {
        // SAFETY: the caller's.
        unsafe { self.errands.push(errand) }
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
        ran
    }
    pub fn is_empty(&self) -> bool {
        self.errands.is_empty() && self.woken.is_empty()
    }
    /// Nothing is on its way here, and nobody has asked for anything [`at_the_end`](DrainList::at_the_end). It takes nothing.
    pub fn is_over(&self) -> bool {
        let then = self.at_the_end.take();
        self.at_the_end.set(then);
        self.errands.is_empty() && (then.is_none() || wrong!(OnlyErrandsAreOnTheWay))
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
/// Before a thread leaves its CPU.
pub(crate) fn nothing_woken<P: Platform>() {
    // SAFETY: looking doesn't sleep.
    let none = unsafe { P::drain_list(|list| list.woken.is_empty()) };
    check(none, "I5: a woken thread was never queued")
}
