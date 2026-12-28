//! A gate's queue, in the order they came. A thread's place in it is on the thread's own stack, and
//! an object's is in the object. Each is linked through itself.
use crate::{
    At, AtomPtr, Drain, Gate, Node, Platform, Slot, Spin, State, Waits, Word, check, must,
    word::{Look, Source},
    wrong,
};
use core::{
    fmt,
    marker::PhantomPinned,
    ptr::{self, NonNull},
    sync::atomic::Ordering::Relaxed,
};

/// Who waits in a place.
pub(crate) enum Who<T: State, L: Spin, P: Platform> {
    /// And what a claim for this place would mean to the thread.
    Thread(*const Word<P>, Source),
    Object(*const Node<T, L, P>),
}
impl<T: State, L: Spin, P: Platform> Clone for Who<T, L, P> {
    #[track_caller]
    fn clone(&self) -> Self {
        *self
    }
}
impl<T: State, L: Spin, P: Platform> Copy for Who<T, L, P> {}

pub(crate) struct Place<T: State, L: Spin, P: Platform> {
    /// The gate whose queue it is in, or was in last. It changes only under that gate's lock.
    /// For an object, it is compared and never followed, alongside checking the gate's own queue.
    home: P::Ptr<Gate<T, L, P>>,
    inner: P::Cell<Inner<T, L, P>>,
    _pin: PhantomPinned,
}
pub(crate) struct Inner<T: State, L: Spin, P: Platform> {
    prev: *const Place<T, L, P>,
    next: *const Place<T, L, P>,
    pub(crate) linked: bool,
    /// Set by `wait_with_rearm` so a concurrent wake or requeue still counts/moves this waiter while it re-arms.
    pub(crate) rearmable: bool,
    /// Set before it is linked.
    pub waiter: Option<(Who<T, L, P>, T::Want)>,
    /// For a thread, which takes it as it leaves. An object's result is in its node.
    pub got: Option<T::Got>,
    /// The next place of the same thread's wait, for the idle check.
    pub also: Option<NonNull<dyn Look>>,
    #[cfg(test)]
    gone: bool,
}

enum Rearm {
    No,
    Yes,
}

impl<T: State, L: Spin, P: Platform> Place<T, L, P> {
    #[track_caller]
    pub fn new() -> Self {
        Self::make(Rearm::No)
    }
    #[track_caller]
    pub fn new_rearmable() -> Self {
        Self::make(Rearm::Yes)
    }
    #[track_caller]
    fn make(rearm: Rearm) -> Self {
        let inner = Inner {
            prev: ptr::null(),
            next: ptr::null(),
            linked: false,
            rearmable: matches!(rearm, Rearm::Yes),
            waiter: None,
            got: None,
            also: None,
            #[cfg(test)]
            gone: false,
        };
        Place {
            home: AtomPtr::new(ptr::null_mut()),
            inner: Slot::new(inner),
            _pin: PhantomPinned,
        }
    }
    /// # Safety
    /// As for `inner`.
    #[track_caller]
    pub unsafe fn is_rearmable(&self) -> bool {
        // SAFETY: the caller's.
        unsafe { self.inner(|i| i.rearmable) }
    }
    /// # Safety
    /// The caller holds the lock of the gate that has this place in its queue. If none has, the
    /// caller is the thread or the object that owns the place.
    #[track_caller]
    pub unsafe fn inner<R>(&self, f: impl FnOnce(&mut Inner<T, L, P>) -> R) -> R {
        self.inner.with(|i| {
            // SAFETY: the caller's.
            let i = unsafe { &mut *i };
            #[cfg(test)]
            check(!i.gone, "I12: a place was used after its wait returned");
            f(i)
        })
    }
    /// # Safety
    /// As for `inner`, and somebody waits here.
    #[track_caller]
    pub unsafe fn waiter(&self) -> (Who<T, L, P>, T::Want) {
        // SAFETY: the caller's.
        let waiter = unsafe { self.inner(|i| i.waiter) };
        must(waiter, "a place in a queue has no waiter")
    }
    #[track_caller]
    pub fn home(&self) -> *const Gate<T, L, P> {
        self.home.load(Relaxed)
    }
    /// Under the locks of both the old gate and the new one, or of the new one if it is in no queue.
    #[track_caller]
    pub fn move_to(&self, home: *const Gate<T, L, P>) {
        self.home.store(home.cast_mut(), Relaxed)
    }
}
impl<T: State, L: Spin, P: Platform> Drop for Place<T, L, P> {
    #[track_caller]
    fn drop(&mut self) {
        self.inner.with(|i| {
            // SAFETY: we have the only reference.
            let i = unsafe { &mut *i };
            check(!i.linked, "I6: a waiter went away while it was in a queue");
            #[cfg(test)]
            {
                i.gone = true
            }
        })
    }
}
impl<T: State, L: Spin, P: Platform> Look for Place<T, L, P> {
    #[track_caller]
    unsafe fn look(&self, at: &mut At<'_, Drain>, out: &mut dyn fmt::Write) -> Waits {
        // SAFETY: the caller's. A gate stays for as long as somebody waits for it.
        unsafe { (*self.home()).look(self, at, out) }
    }
    #[track_caller]
    unsafe fn also(&self) -> Option<NonNull<dyn Look>> {
        // SAFETY: as above.
        unsafe { self.inner(|i| i.also) }
    }
}

pub(crate) struct Queue<T: State, L: Spin, P: Platform> {
    first: *const Place<T, L, P>,
    last: *const Place<T, L, P>,
}
/// A place in the queue is valid, because whoever put it there promised so. All of these need the
/// gate's lock, which guards the queue.
impl<T: State, L: Spin, P: Platform> Queue<T, L, P> {
    #[track_caller]
    pub fn new() -> Self {
        Queue {
            first: ptr::null(),
            last: ptr::null(),
        }
    }
    #[track_caller]
    pub fn is_empty(&self) -> bool {
        self.first.is_null()
    }
    #[track_caller]
    pub fn first<'a>(&self) -> Option<&'a Place<T, L, P>> {
        // SAFETY: it is in the queue, so it is valid.
        unsafe { self.first.as_ref() }
    }
    #[track_caller]
    pub fn tail<'a>(&self) -> Option<&'a Place<T, L, P>> {
        // SAFETY: it is in the queue, so it is valid.
        unsafe { self.last.as_ref() }
    }
    #[track_caller]
    pub fn last(&self) -> *const Place<T, L, P> {
        self.last
    }
    #[track_caller]
    pub fn before<'a>(&self, place: &Place<T, L, P>) -> Option<&'a Place<T, L, P>> {
        // SAFETY: both are in the queue.
        unsafe { place.inner(|i| i.prev).as_ref() }
    }
    #[track_caller]
    pub fn after<'a>(&self, place: &Place<T, L, P>) -> Option<&'a Place<T, L, P>> {
        // SAFETY: both are in the queue.
        unsafe { place.inner(|i| i.next).as_ref() }
    }
    /// True if `place` is linked in this queue. Only compares pointers, never follows `place`.
    #[track_caller]
    pub fn has(&self, place: &Place<T, L, P>) -> bool {
        let mut next = self.first();
        while let Some(p) = next {
            if ptr::eq(p, place) {
                return true;
            }
            next = self.after(p);
        }
        false
    }
    /// Inserts `place` right after `after`, or at the front when `after` is `None`.
    ///
    /// # Safety
    /// The place neither moves nor goes away until `unlink`.
    #[track_caller]
    pub unsafe fn insert_after(&mut self, after: Option<&Place<T, L, P>>, place: &Place<T, L, P>) {
        // SAFETY: it is in no queue yet, and the caller is about to wait in it. `after` and its
        // neighbours are in this queue.
        unsafe {
            match after {
                Some(prev) => {
                    let next = prev.inner(|i| i.next);
                    place.inner(|i| {
                        check(!i.linked, "I6: a place joined two queues");
                        (i.prev, i.next, i.linked) = (prev, next, true);
                    });
                    prev.inner(|i| i.next = place);
                    match next.as_ref() {
                        Some(n) => n.inner(|i| i.prev = place),
                        None => self.last = place,
                    }
                }
                None => {
                    let old = self.first;
                    place.inner(|i| {
                        check(!i.linked, "I6: a place joined two queues");
                        (i.prev, i.next, i.linked) = (ptr::null(), old, true);
                    });
                    match old.as_ref() {
                        Some(first) => first.inner(|i| i.prev = place),
                        None => self.last = place,
                    }
                    self.first = place;
                }
            }
        }
    }
    /// # Safety
    /// The place neither moves nor goes away until `unlink`.
    #[track_caller]
    pub unsafe fn push(&mut self, place: &Place<T, L, P>) {
        if wrong!(LifoQueue) {
            // SAFETY: the caller's.
            return unsafe { self.insert_after(None, place) };
        }
        // SAFETY: `self.last` is in this queue if non-null.
        let last = unsafe { self.last.as_ref() };
        // SAFETY: the caller's.
        unsafe { self.insert_after(last, place) }
    }
    /// Does nothing if it is in no queue.
    ///
    /// # Safety
    /// It isn't in another gate's queue.
    #[track_caller]
    pub unsafe fn unlink(&mut self, place: &Place<T, L, P>) {
        // SAFETY: the caller's, and its neighbours are in this queue too.
        unsafe {
            let (prev, next, linked) = place.inner(|i| {
                let old = (i.prev, i.next, i.linked);
                (i.prev, i.next, i.linked) = (ptr::null(), ptr::null(), false);
                old
            });
            if !linked {
                return;
            }
            let ours = (!prev.is_null() || ptr::eq(self.first, place))
                && (!next.is_null() || ptr::eq(self.last, place));
            check(ours, "I6: a waiter left a queue that it wasn't in");
            match prev.as_ref() {
                Some(p) => p.inner(|i| i.next = next),
                None => self.first = next,
            }
            match next.as_ref() {
                Some(n) => n.inner(|i| i.prev = prev),
                None => self.last = prev,
            }
        }
    }
}
