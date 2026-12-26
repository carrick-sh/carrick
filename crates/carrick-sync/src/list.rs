//! A gate's queue: a doubly-linked list in arrival order for ordinary gates, and an intrusive AVL
//! tree sorted by deadline (FIFO for equal deadlines) for [`Clock`]. A thread's place lies on its
//! own stack, and an object's lies in the object. Each is linked through itself.
use crate::{
    At, AtomPtr, Clock, Drain, Gate, Node, Platform, Slot, Spin, State, Ticks, Waits, Word, check,
    gate::as_ticks,
    must,
    word::{Look, Source},
    wrong,
};
use core::{
    any::TypeId,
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
    /// List: `prev`. Tree: `left`.
    prev: *const Place<T, L, P>,
    /// List: `next`. Tree: `right`.
    next: *const Place<T, L, P>,
    /// Tree only: parent pointer (`null` at root and in lists).
    parent: *const Place<T, L, P>,
    /// Tree only: subtree height (`1` at leaves, `0` when unlinked or in a list).
    height: u8,
    linked: bool,
    /// Set before it is linked.
    pub waiter: Option<(Who<T, L, P>, T::Want)>,
    /// For a thread, which takes it as it leaves. An object's result is in its node.
    pub got: Option<T::Got>,
    /// The next place of the same thread's wait, for the idle check.
    pub also: Option<NonNull<dyn Look>>,
    #[cfg(test)]
    gone: bool,
}

impl<T: State, L: Spin, P: Platform> Place<T, L, P> {
    pub fn new() -> Self {
        let inner = Inner {
            prev: ptr::null(),
            next: ptr::null(),
            parent: ptr::null(),
            height: 0,
            linked: false,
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
        unsafe { self.inner(|i| i.also) }
    }
}

/// Tree node link helpers. All require the gate's lock and valid pointers in this tree.
unsafe fn left<T: State, L: Spin, P: Platform>(p: *const Place<T, L, P>) -> *const Place<T, L, P> {
    // SAFETY: caller guarantees `p` is non-null and in the locked tree.
    unsafe { (*p).inner(|i| i.prev) }
}
unsafe fn right<T: State, L: Spin, P: Platform>(p: *const Place<T, L, P>) -> *const Place<T, L, P> {
    // SAFETY: caller guarantees `p` is non-null and in the locked tree.
    unsafe { (*p).inner(|i| i.next) }
}
unsafe fn parent<T: State, L: Spin, P: Platform>(
    p: *const Place<T, L, P>,
) -> *const Place<T, L, P> {
    // SAFETY: caller guarantees `p` is non-null and in the locked tree.
    unsafe { (*p).inner(|i| i.parent) }
}
unsafe fn height<T: State, L: Spin, P: Platform>(p: *const Place<T, L, P>) -> u8 {
    if p.is_null() {
        0
    } else {
        // SAFETY: caller guarantees `p` is in the locked tree.
        unsafe { (*p).inner(|i| i.height) }
    }
}
unsafe fn set_left<T: State, L: Spin, P: Platform>(
    p: *const Place<T, L, P>,
    v: *const Place<T, L, P>,
) {
    // SAFETY: caller guarantees `p` is non-null and in the locked tree.
    unsafe { (*p).inner(|i| i.prev = v) }
}
unsafe fn set_right<T: State, L: Spin, P: Platform>(
    p: *const Place<T, L, P>,
    v: *const Place<T, L, P>,
) {
    // SAFETY: caller guarantees `p` is non-null and in the locked tree.
    unsafe { (*p).inner(|i| i.next = v) }
}
unsafe fn set_parent<T: State, L: Spin, P: Platform>(
    p: *const Place<T, L, P>,
    v: *const Place<T, L, P>,
) {
    // SAFETY: caller guarantees `p` is non-null and in the locked tree.
    unsafe { (*p).inner(|i| i.parent = v) }
}
unsafe fn set_height<T: State, L: Spin, P: Platform>(p: *const Place<T, L, P>, h: u8) {
    // SAFETY: caller guarantees `p` is non-null and in the locked tree.
    unsafe { (*p).inner(|i| i.height = h) }
}
unsafe fn fix_height<T: State, L: Spin, P: Platform>(p: *const Place<T, L, P>) {
    // SAFETY: caller guarantees `p` and its children are in the locked tree.
    unsafe {
        let h = 1 + height(left(p)).max(height(right(p)));
        set_height(p, h);
    }
}
unsafe fn balance<T: State, L: Spin, P: Platform>(p: *const Place<T, L, P>) -> i16 {
    // SAFETY: caller guarantees `p` and its children are in the locked tree.
    unsafe { i16::from(height(left(p))) - i16::from(height(right(p))) }
}

pub(crate) struct Queue<T: State, L: Spin, P: Platform> {
    /// Head of the list, or leftmost (earliest) node of the tree. `null` iff empty.
    first: *const Place<T, L, P>,
    /// Tail of the list, or root of the tree. `null` iff empty.
    last: *const Place<T, L, P>,
}
/// A place in the queue is valid, because whoever put it there promised so. All of these need the
/// gate's lock, which guards the queue.
impl<T: State, L: Spin, P: Platform> Queue<T, L, P> {
    pub fn new() -> Self {
        Queue {
            first: ptr::null(),
            last: ptr::null(),
        }
    }
    /// True when this gate uses the deadline-sorted AVL tree instead of a doubly-linked list.
    pub fn is_tree() -> bool {
        TypeId::of::<T>() == TypeId::of::<Clock>() && !wrong!(TickLooksAtOne)
    }
    pub fn is_empty(&self) -> bool {
        self.first.is_null()
    }
    pub fn first<'a>(&self) -> Option<&'a Place<T, L, P>> {
        // SAFETY: it is in the queue, so it is valid.
        unsafe { self.first.as_ref() }
    }
    pub fn last(&self) -> *const Place<T, L, P> {
        if Self::is_tree() {
            // SAFETY: all nodes in the tree are valid under the gate's lock.
            unsafe { self.last_tree() }
        } else {
            self.last
        }
    }
    pub fn after<'a>(&self, place: &Place<T, L, P>) -> Option<&'a Place<T, L, P>> {
        if Self::is_tree() {
            // SAFETY: `place` and its neighbours are in this tree under the gate's lock.
            unsafe { self.after_tree(place) }
        } else {
            // SAFETY: both are in the queue.
            unsafe { place.inner(|i| i.next).as_ref() }
        }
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
    /// Inserts `place` right after `after`, or at the front when `after` is `None`. List mode only.
    ///
    /// # Safety
    /// The place neither moves nor goes away until `unlink`.
    unsafe fn insert_after(&mut self, after: Option<&Place<T, L, P>>, place: &Place<T, L, P>) {
        // SAFETY: it is in no queue yet, and the caller is about to wait in it. `after` and its
        // neighbours are in this queue.
        unsafe {
            match after {
                Some(prev) => {
                    let next = prev.inner(|i| i.next);
                    place.inner(|i| {
                        check(!i.linked, "I6: a place joined two queues");
                        (i.prev, i.next, i.parent, i.height, i.linked) =
                            (prev, next, ptr::null(), 0, true);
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
                        (i.prev, i.next, i.parent, i.height, i.linked) =
                            (ptr::null(), old, ptr::null(), 0, true);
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
    /// The place neither moves nor goes away until `unlink`. List mode only.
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
    /// Inserts `place` into the clock's AVL tree by `deadline` (FIFO for equal deadlines).
    /// Returns `true` if `place` became the new earliest waiter in the tree.
    ///
    /// # Safety
    /// `Self::is_tree()` holds, `place` has its waiter already, and it neither moves nor goes away
    /// until `unlink`.
    pub unsafe fn insert_sorted(&mut self, place: &Place<T, L, P>, deadline: Ticks) -> bool {
        // SAFETY: `place` is unlinked and owned by the caller; all nodes in `self` are valid under
        // the gate's lock.
        unsafe {
            place.inner(|i| {
                check(!i.linked, "I6: a place joined two queues");
                (i.prev, i.next, i.parent, i.height, i.linked) =
                    (ptr::null(), ptr::null(), ptr::null(), 1, true);
            });
            if self.last.is_null() {
                #[cfg(test)]
                crate::gate::looks::clock();
                self.first = place;
                self.last = place;
                return true;
            }
            let middle_to_back = wrong!(TimerMiddleToBack)
                && self.first().is_some_and(|f| {
                    let (_, its) = f.waiter();
                    as_ticks::<T>(&its).is_some_and(|d| deadline >= d)
                });
            let mut cur = self.last;
            let mut p = ptr::null();
            let mut went_left = false;
            while !cur.is_null() {
                #[cfg(test)]
                crate::gate::looks::clock();
                p = cur;
                let (_, its) = (*cur).waiter();
                let cur_d = must(as_ticks::<T>(&its), "a clock's queue holds only ticks");
                went_left = if middle_to_back {
                    false
                } else if wrong!(ATimeTakesTheWrongSide) {
                    deadline > cur_d
                } else {
                    deadline < cur_d || deadline == cur_d && wrong!(EqualTimerGoesFirst)
                };
                cur = if went_left { left(cur) } else { right(cur) };
            }
            set_parent(place, p);
            let is_first = if went_left {
                set_left(p, place);
                if ptr::eq(p, self.first) {
                    self.first = place;
                    true
                } else {
                    false
                }
            } else {
                set_right(p, place);
                false
            };
            self.rebalance(p);
            is_first
        }
    }
    /// Does nothing if it is in no queue.
    ///
    /// # Safety
    /// It isn't in another gate's queue.
    pub unsafe fn unlink(&mut self, place: &Place<T, L, P>) {
        if Self::is_tree() {
            // SAFETY: the caller's.
            return unsafe { self.unlink_tree(place) };
        }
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

    /// Removes `place` from the AVL tree and rebalances in O(log N) steps.
    ///
    /// # Safety
    /// `Self::is_tree()` holds and `place` isn't in another gate's queue.
    #[inline(never)]
    unsafe fn unlink_tree(&mut self, place: &Place<T, L, P>) {
        // SAFETY: all nodes in `self` are valid under the gate's lock.
        unsafe {
            if !place.inner(|i| i.linked) {
                return;
            }
            let root = self.last;
            let z = ptr::from_ref(place);
            let ours = if root.is_null() {
                false
            } else {
                let mut r = z;
                loop {
                    let p = parent(r);
                    if p.is_null() {
                        break ptr::eq(r, root);
                    }
                    r = p;
                }
            };
            check(ours, "I6: a waiter left a queue that it wasn't in");
            #[cfg(test)]
            crate::gate::looks::clock();
            if ptr::eq(self.first, z) {
                self.first = self.after_tree(place).map_or(ptr::null(), ptr::from_ref);
            }
            let (zl, zr, zp) = (left(z), right(z), parent(z));
            let rebal_from = if zl.is_null() || zr.is_null() {
                let child = if !zl.is_null() { zl } else { zr };
                if !child.is_null() {
                    set_parent(child, zp);
                }
                if zp.is_null() {
                    self.last = child;
                } else if ptr::eq(left(zp), z) {
                    set_left(zp, child);
                } else {
                    set_right(zp, child);
                }
                zp
            } else {
                let mut y = zr;
                while !left(y).is_null() {
                    #[cfg(test)]
                    crate::gate::looks::clock();
                    y = left(y);
                }
                #[cfg(carrick_planted)]
                if wrong!(EqualTimesChangePlaces) {
                    let yd = as_ticks::<T>(&(*y).waiter().1);
                    while !right(y).is_null() {
                        let r = right(y);
                        if left(r).is_null() && as_ticks::<T>(&(*r).waiter().1) == yd {
                            y = r;
                        } else {
                            break;
                        }
                    }
                }
                let start = if ptr::eq(parent(y), z) {
                    y
                } else {
                    let yp = parent(y);
                    let yr = right(y);
                    if ptr::eq(left(yp), y) {
                        set_left(yp, yr);
                    } else {
                        set_right(yp, yr);
                    }
                    if !yr.is_null() {
                        set_parent(yr, yp);
                    }
                    set_right(y, zr);
                    set_parent(zr, y);
                    yp
                };
                set_parent(y, zp);
                if zp.is_null() {
                    self.last = y;
                } else if ptr::eq(left(zp), z) {
                    set_left(zp, y);
                } else {
                    set_right(zp, y);
                }
                set_left(y, zl);
                set_parent(zl, y);
                set_height(y, height(z));
                start
            };
            place.inner(|i| {
                (i.prev, i.next, i.parent, i.height, i.linked) =
                    (ptr::null(), ptr::null(), ptr::null(), 0, false);
            });
            self.rebalance(rebal_from);
        }
    }
    /// Restores AVL height and balance from `cur` up to the root.
    unsafe fn rebalance(&mut self, mut cur: *const Place<T, L, P>) {
        if wrong!(ClockTreeNeverBalances) {
            return;
        }
        // SAFETY: `cur` and all ancestors/children are in the locked tree.
        unsafe {
            while !cur.is_null() {
                #[cfg(test)]
                crate::gate::looks::clock();
                let old_h = height(cur);
                let bal = balance(cur);
                if bal > 1 {
                    if balance(left(cur)) < 0 {
                        self.rotate_left(left(cur));
                    }
                    cur = self.rotate_right(cur);
                } else if bal < -1 {
                    if balance(right(cur)) > 0 {
                        self.rotate_right(right(cur));
                    }
                    cur = self.rotate_left(cur);
                } else {
                    fix_height(cur);
                }
                if height(cur) == old_h {
                    break;
                }
                cur = parent(cur);
            }
        }
    }
    unsafe fn rotate_left(&mut self, x: *const Place<T, L, P>) -> *const Place<T, L, P> {
        // SAFETY: `x` and `right(x)` are non-null nodes in the locked tree.
        unsafe {
            let y = right(x);
            let b = left(y);
            set_right(x, b);
            if !b.is_null() {
                set_parent(b, x);
            }
            let xp = parent(x);
            set_parent(y, xp);
            if xp.is_null() {
                self.last = y;
            } else if ptr::eq(left(xp), x) {
                set_left(xp, y);
            } else {
                set_right(xp, y);
            }
            set_left(y, x);
            set_parent(x, y);
            fix_height(x);
            fix_height(y);
            y
        }
    }
    unsafe fn rotate_right(&mut self, x: *const Place<T, L, P>) -> *const Place<T, L, P> {
        // SAFETY: `x` and `left(x)` are non-null nodes in the locked tree.
        unsafe {
            let y = left(x);
            let b = right(y);
            set_left(x, b);
            if !b.is_null() {
                set_parent(b, x);
            }
            let xp = parent(x);
            set_parent(y, xp);
            if xp.is_null() {
                self.last = y;
            } else if ptr::eq(left(xp), x) {
                set_left(xp, y);
            } else {
                set_right(xp, y);
            }
            set_right(y, x);
            set_parent(x, y);
            fix_height(x);
            fix_height(y);
            y
        }
    }
    /// In-order successor of `place` in the AVL tree.
    unsafe fn after_tree<'a>(&self, place: &Place<T, L, P>) -> Option<&'a Place<T, L, P>> {
        // SAFETY: `place` and its neighbours are in this tree under the gate's lock.
        unsafe {
            let mut cur = right(place);
            if !cur.is_null() {
                while !left(cur).is_null() {
                    cur = left(cur);
                }
                return cur.as_ref();
            }
            let mut cur = ptr::from_ref(place);
            let mut p = parent(cur);
            while !p.is_null() && ptr::eq(right(p), cur) {
                cur = p;
                p = parent(p);
            }
            p.as_ref()
        }
    }
    /// Rightmost (latest) node in the AVL tree.
    unsafe fn last_tree(&self) -> *const Place<T, L, P> {
        // SAFETY: all nodes in the tree are valid under the gate's lock.
        unsafe {
            let mut cur = self.last;
            if cur.is_null() {
                return ptr::null();
            }
            while !right(cur).is_null() {
                cur = right(cur);
            }
            cur
        }
    }
    /// Verifies AVL structural invariants in debug builds.
    pub fn audit(&self) {
        if !cfg!(debug_assertions) || !Self::is_tree() {
            return;
        }
        // SAFETY: we hold the gate's lock, so every node in the tree is valid.
        unsafe {
            if self.last.is_null() {
                check(self.first.is_null(), "I2: empty clock tree kept a first");
                return;
            }
            check(
                parent(self.last).is_null(),
                "I2: clock tree root has a parent",
            );
            let mut leftmost = self.last;
            while !left(leftmost).is_null() {
                leftmost = left(leftmost);
            }
            check(
                ptr::eq(leftmost, self.first),
                "I2: clock tree first isn't leftmost",
            );
            let mut cur = self.first();
            while let Some(p) = cur {
                let raw = ptr::from_ref(p);
                let (l, r) = (left(raw), right(raw));
                check(p.inner(|i| i.linked), "I2: unlinked node in clock tree");
                if !l.is_null() {
                    check(
                        ptr::eq(parent(l), raw),
                        "I2: clock tree left child parent mismatch",
                    );
                }
                if !r.is_null() {
                    check(
                        ptr::eq(parent(r), raw),
                        "I2: clock tree right child parent mismatch",
                    );
                }
                if !wrong!(ClockTreeNeverBalances) {
                    let want_h = 1 + height(l).max(height(r));
                    check(height(raw) == want_h, "I2: clock tree height mismatch");
                    check(
                        (-1..=1).contains(&balance(raw)),
                        "I2: clock tree out of balance",
                    );
                }
                cur = self.after_tree(p);
            }
        }
    }
}

/// Temporary singly-linked list of already-unlinked places used when `shift` moves timers within
/// the same clock, so no moved timer can be visited a second time during the scan.
pub(crate) struct Detached<T: State, L: Spin, P: Platform> {
    first: *const Place<T, L, P>,
    last: *const Place<T, L, P>,
}
impl<T: State, L: Spin, P: Platform> Detached<T, L, P> {
    pub fn new() -> Self {
        Detached {
            first: ptr::null(),
            last: ptr::null(),
        }
    }
    /// # Safety
    /// `place` is unlinked from every queue, valid under the gate's lock, and not already in `self`.
    pub unsafe fn push(&mut self, place: &Place<T, L, P>) {
        // SAFETY: caller guarantees `place` is unlinked and valid under the gate's lock.
        unsafe {
            place.inner(|i| i.next = ptr::null());
            match self.last.as_ref() {
                Some(last) => last.inner(|i| i.next = place),
                None => self.first = place,
            }
            self.last = place;
        }
    }
    /// # Safety
    /// All nodes previously pushed are still valid under the gate's lock.
    pub unsafe fn pop<'a>(&mut self) -> Option<&'a Place<T, L, P>> {
        // SAFETY: `self.first` was pushed while unlinked under the gate's lock.
        unsafe {
            let first = self.first.as_ref()?;
            let next = first.inner(|i| {
                let n = i.next;
                i.next = ptr::null();
                n
            });
            self.first = next;
            if next.is_null() {
                self.last = ptr::null();
            }
            Some(first)
        }
    }
}
