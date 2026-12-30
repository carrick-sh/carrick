//! A gate's queue, in the order they came. A thread's place in it is on the thread's own stack, and
//! an object's is in the object. Each is linked through itself.
use crate::{
    At, AtomPtr, ChangeL, Drain, Gate, Node, Platform, Slot, Spin, State, Waits, Word, check,
    gate::leave,
    must, stop,
    word::{Look, Source},
    wrong,
};
use core::{
    cell::Cell,
    fmt,
    marker::PhantomPinned,
    pin::Pin,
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
    /// Only its thread changes it, under no lock, and only the idle check reads it besides. An object's is always free.
    ///
    /// The place that the same wait has joined before this one, and the first one's is itself. That's [`InAWait`] in the room of a pointer: each
    /// node of an object has this too, and with one word more fewer streams fit into a page.
    wait: P::Cell<Option<NonNull<dyn Look>>>,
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
    #[cfg(test)]
    gone: bool,
}

/// Whether a wait of its thread has this place, from before it looks at the gate until it has left the queue.
enum InAWait {
    No,
    /// And the place that the same wait joined before this one.
    After(Option<NonNull<dyn Look>>),
}

enum Rearm {
    No,
    Yes,
}

impl<T: State, L: Spin, P: Platform> Place<T, L, P> {
    pub fn new() -> Self {
        Self::make(Rearm::No)
    }
    pub fn new_rearmable() -> Self {
        Self::make(Rearm::Yes)
    }
    fn make(rearm: Rearm) -> Self {
        let inner = Inner {
            prev: ptr::null(),
            next: ptr::null(),
            linked: false,
            rearmable: matches!(rearm, Rearm::Yes),
            waiter: None,
            got: None,
            #[cfg(test)]
            gone: false,
        };
        Place {
            home: AtomPtr::new(ptr::null_mut()),
            inner: Slot::new(inner),
            wait: Slot::new(None),
            _pin: PhantomPinned,
        }
    }
    /// # Safety
    /// As for `inner`.
    pub unsafe fn is_rearmable(&self) -> bool {
        // SAFETY: the caller's.
        unsafe { self.inner(|i| i.rearmable) }
    }
    /// # Safety
    /// The caller holds the lock of the gate that has this place in its queue. If none has, the
    /// caller is the thread or the object that owns the place.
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
    pub unsafe fn waiter(&self) -> (Who<T, L, P>, T::Want) {
        // SAFETY: the caller's.
        let waiter = unsafe { self.inner(|i| i.waiter) };
        must(waiter, "a place in a queue has no waiter")
    }
    /// Its thread's wait has it from now on.
    pub fn is_joined(&self, before: Option<NonNull<dyn Look>>) {
        self.check_free();
        let before = before.unwrap_or(NonNull::from(self));
        // SAFETY: only its thread uses this.
        self.wait.with(|w| unsafe { *w = Some(before) })
    }
    fn is_in_a_wait(&self, wait: Option<NonNull<dyn Look>>) -> InAWait {
        match wait {
            None => InAWait::No,
            Some(first) if ptr::addr_eq(first.as_ptr(), self) => InAWait::After(None),
            Some(before) => InAWait::After(Some(before)),
        }
    }
    /// Only for its thread. If its wait has this place already, somebody has listed one watch twice.
    pub fn check_free(&self) {
        // SAFETY: only its thread changes this.
        let wait = self.wait.with(|w| unsafe { *w });
        check(
            wait.is_none() || wrong!(NobodyNoticesASecondListing),
            "a wait has one watch twice",
        )
    }
    pub fn home(&self) -> *const Gate<T, L, P> {
        self.home.load(Relaxed)
    }
    /// Under the locks of both the old gate and the new one, or of the new one if it is in no queue.
    pub fn move_to(&self, home: *const Gate<T, L, P>) {
        self.home.store(home.cast_mut(), Relaxed)
    }
}
impl<T: State, L: Spin, P: Platform> Drop for Place<T, L, P> {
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
    unsafe fn look(&self, at: &mut At<'_, Drain>, out: &mut dyn fmt::Write) -> Waits {
        // SAFETY: the caller's. A gate stays for as long as somebody waits for it.
        unsafe { (*self.home()).look(self, at, out) }
    }
    unsafe fn also(&self) -> Option<NonNull<dyn Look>> {
        // SAFETY: as above.
        match self.is_in_a_wait(self.wait.with(|w| unsafe { *w })) {
            InAWait::No => None,
            InAWait::After(before) => before,
        }
    }
    unsafe fn leave(&self, at: &mut At<'_, ChangeL>) -> bool {
        // SAFETY: the caller's.
        let got = leave(unsafe { Pin::new_unchecked(self) }, at);
        let some = got.is_some();
        // SAFETY: it's in no queue now, and it's this thread's.
        unsafe { self.inner(|i| i.got = got) };
        some
    }
    unsafe fn is_free(&self) -> Option<NonNull<dyn Look>> {
        // SAFETY: the caller's.
        match self.is_in_a_wait(self.wait.with(|w| unsafe { (*w).take() })) {
            InAWait::After(before) => before,
            InAWait::No => stop("I6: a wait leaves a place that it doesn't have"),
        }
    }
}

/// Where the crowd of a gate begins, and where a walk along it goes on: [`State::crowd`](crate::State::crowd). Only the gate reads and writes
/// it, under its lock.
///
/// It names no type of the places, because a state doesn't know its gate's level or platform.
#[derive(Debug)]
pub struct Crowd {
    /// The first of those who stand behind all that have gone [before the crowd](Queue::push_before_the_crowd). Null if there is none.
    first: Cell<*const ()>,
    /// Where a walk of several holds goes on. Whoever stands there and leaves moves it on. Null if no walk is on its way, or if nobody was
    /// left there.
    goes_on: Cell<*const ()>,
}
// SAFETY: it's in a gate's state, so only whoever has the gate's lock gets at it. What it points to is `Send` as in `Waiting`.
unsafe impl Send for Crowd {}
impl Crowd {
    /// # Safety
    /// It's part of one gate's state for as long as that lives, and `State::crowd` lends this one, always. Nobody puts it into another gate's
    /// state, or swaps the two.
    pub const unsafe fn new() -> Crowd {
        Crowd {
            first: Cell::new(ptr::null()),
            goes_on: Cell::new(ptr::null()),
        }
    }
    pub(crate) fn begins_at<T: State, L: Spin, P: Platform>(&self, place: &Place<T, L, P>) -> bool {
        ptr::eq(self.first.get(), ptr::from_ref(place).cast())
    }
    /// `place` is in this gate's queue.
    pub(crate) fn goes_on_at<T: State, L: Spin, P: Platform>(
        &self,
        place: Option<&Place<T, L, P>>,
    ) {
        let place = place.map_or(ptr::null(), ptr::from_ref);
        self.goes_on.set(place.cast())
    }
}

pub(crate) struct Queue<T: State, L: Spin, P: Platform> {
    first: *const Place<T, L, P>,
    last: *const Place<T, L, P>,
}
impl<T: State, L: Spin, P: Platform> Queue<T, L, P> {
    /// Each container, process and stream has a gate, and pays for what is in here. 16 bytes more, and a machine with thousands of streams
    /// had no memory left (`no_stream_left_is_no_memory`).
    const IS_SMALL: () = check(
        size_of::<Self>() == 2 * size_of::<*const ()>(),
        "a queue has two ends, and nothing else",
    );
}
/// A place in the queue is valid, because whoever put it there promised so. All of these need the
/// gate's lock, which guards the queue. And each `crowd` is this gate's: [`Crowd::new`].
impl<T: State, L: Spin, P: Platform> Queue<T, L, P> {
    pub fn new() -> Self {
        const { Self::IS_SMALL };
        Queue {
            first: ptr::null(),
            last: ptr::null(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.first.is_null()
    }
    pub fn first<'a>(&self) -> Option<&'a Place<T, L, P>> {
        // SAFETY: it is in the queue, so it is valid.
        unsafe { self.first.as_ref() }
    }
    pub fn tail<'a>(&self) -> Option<&'a Place<T, L, P>> {
        // SAFETY: it is in the queue, so it is valid.
        unsafe { self.last.as_ref() }
    }
    pub fn crowds_first<'a>(&self, crowd: &Crowd) -> Option<&'a Place<T, L, P>> {
        // SAFETY: it is in the queue, or it would have moved on as it left. Only `push` writes it, so it's a place of this type.
        unsafe { crowd.first.get().cast::<Place<T, L, P>>().as_ref() }
    }
    pub fn goes_on<'a>(&self, crowd: &Crowd) -> Option<&'a Place<T, L, P>> {
        // SAFETY: as for `crowds_first`, and only a walk along this queue writes it.
        unsafe { crowd.goes_on.get().cast::<Place<T, L, P>>().as_ref() }
    }
    pub fn before<'a>(&self, place: &Place<T, L, P>) -> Option<&'a Place<T, L, P>> {
        // SAFETY: both are in the queue.
        unsafe { place.inner(|i| i.prev).as_ref() }
    }
    pub fn after<'a>(&self, place: &Place<T, L, P>) -> Option<&'a Place<T, L, P>> {
        // SAFETY: both are in the queue.
        unsafe { place.inner(|i| i.next).as_ref() }
    }
    /// True if `place` is linked in this queue. Only compares pointers, never follows `place`.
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
    /// Behind the others who came this way, and before the crowd.
    ///
    /// # Safety
    /// The place neither moves nor goes away until `unlink`.
    pub unsafe fn push_before_the_crowd(&mut self, place: &Place<T, L, P>, crowd: &Crowd) {
        let last = match self.crowds_first(crowd) {
            Some(first) => self.before(first),
            None => self.tail(),
        };
        // SAFETY: the caller's.
        unsafe { self.insert_after(last, place) }
    }
    /// At the back, as one of the crowd if there is one.
    ///
    /// # Safety
    /// The place neither moves nor goes away until `unlink`.
    pub unsafe fn push(&mut self, place: &Place<T, L, P>, crowd: Option<&Crowd>) {
        if let Some(crowd) = crowd
            && crowd.first.get().is_null()
        {
            crowd.first.set(ptr::from_ref(place).cast())
        }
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
    pub unsafe fn unlink(&mut self, place: &Place<T, L, P>, crowd: Option<&Crowd>) {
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
            if let Some(crowd) = crowd {
                let its = ptr::from_ref(place).cast();
                if ptr::eq(crowd.first.get(), its) {
                    crowd.first.set(next.cast())
                }
                if ptr::eq(crowd.goes_on.get(), its) && !wrong!(AWalkGoesOnAtOneWhoLeft) {
                    crowd.goes_on.set(next.cast())
                }
            }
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
