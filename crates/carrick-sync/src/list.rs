//! Waiters in the order they came. Nodes live on their waiter's stack, linked through themselves.
use crate::gate::{Gate, State};
use crate::lock::Level;
use crate::word::{Source, Thread};
use crate::{AtomPtr, Platform, Slot, check};
use core::marker::PhantomPinned;
use core::ptr;

const ALIVE: u32 = 0x600d_60de;

pub(crate) struct Node<T: State, L: Level, P: Platform> {
    /// The gate that holds this node, or did last. Changed only with both gates locked.
    pub home: P::Ptr<Gate<T, L, P>>,
    pub thread: *const Thread<P>,
    pub source: Source,
    inner: P::Cell<Inner<T, L, P>>,
    _pin: PhantomPinned,
}
pub(crate) struct Inner<T: State, L: Level, P: Platform> {
    prev: *const Node<T, L, P>,
    next: *const Node<T, L, P>,
    linked: bool,
    alive: u32,
    pub want: T::Want,
    pub got: Option<T::Got>,
}

impl<T: State, L: Level, P: Platform> Node<T, L, P> {
    pub fn new(home: &Gate<T, L, P>, thread: &Thread<P>, source: Source, want: T::Want) -> Self {
        let inner = Inner { prev: ptr::null(), next: ptr::null(), linked: false, alive: ALIVE, want, got: None };
        let home = AtomPtr::new(ptr::from_ref(home).cast_mut());
        Node { home, thread, source, inner: Slot::new(inner), _pin: PhantomPinned }
    }
    /// Only under the home gate's lock, or by the waiter once it has left the queue.
    pub fn inner<R>(&self, f: impl FnOnce(&mut Inner<T, L, P>) -> R) -> R {
        self.inner.with(|i| {
            // SAFETY: the caller has the lock that guards it.
            let i = unsafe { &mut *i };
            check(i.alive == ALIVE, "I12: a node was used after its wait returned");
            f(i)
        })
    }
    pub fn thread(&self) -> &Thread<P> {
        // SAFETY: a thread outlives its own waits.
        unsafe { &*self.thread }
    }
}
impl<T: State, L: Level, P: Platform> Drop for Node<T, L, P> {
    fn drop(&mut self) {
        self.inner(|i| {
            if i.linked {
                panic!("I6: a wait returned while still enrolled")
            }
            i.alive = 0
        })
    }
}

pub(crate) struct List<T: State, L: Level, P: Platform> {
    head: *const Node<T, L, P>,
    pub tail: *const Node<T, L, P>,
}
impl<T: State, L: Level, P: Platform> List<T, L, P> {
    pub fn new() -> Self {
        List { head: ptr::null(), tail: ptr::null() }
    }
    pub fn is_empty(&self) -> bool {
        self.head.is_null()
    }
    pub fn first<'a>(&self) -> Option<&'a Node<T, L, P>> {
        // SAFETY: a linked node is alive, because its waiter unlinks it before returning.
        unsafe { self.head.as_ref() }
    }
    pub fn after<'a>(&self, n: &Node<T, L, P>) -> Option<&'a Node<T, L, P>> {
        // SAFETY: as in `first`.
        unsafe { n.inner(|i| i.next).as_ref() }
    }
    pub fn push_back(&mut self, n: &Node<T, L, P>) {
        let old = self.tail;
        n.inner(|i| {
            check(!i.linked, "I6: a node was enrolled twice");
            (i.prev, i.next, i.linked) = (old, ptr::null(), true);
        });
        // SAFETY: as in `first`.
        match unsafe { old.as_ref() } {
            Some(t) => t.inner(|i| i.next = n),
            None => self.head = n,
        }
        self.tail = n;
    }
    /// Does nothing if it isn't linked.
    pub fn unlink(&mut self, n: &Node<T, L, P>) {
        let (prev, next, linked) = n.inner(|i| {
            let old = (i.prev, i.next, i.linked);
            (i.prev, i.next, i.linked) = (ptr::null(), ptr::null(), false);
            old
        });
        if !linked {
            return;
        }
        // SAFETY: as in `first`.
        match unsafe { prev.as_ref() } {
            Some(p) => p.inner(|i| i.next = next),
            None => self.head = next,
        }
        match unsafe { next.as_ref() } {
            Some(s) => s.inner(|i| i.prev = prev),
            None => self.tail = prev,
        }
    }
}
