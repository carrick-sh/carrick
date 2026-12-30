//! Objects that wait. They have no thread, so a grant leaves an errand for the CPU that made it.
use crate::{
    At, Drain, Errand, Gate, Level, Locked, Platform, Spin, State, Waits, check,
    gate::Waiting,
    level::NodeL,
    list::{Place, Who},
    stop,
    word::say,
    wrong,
};
use core::{
    cell::Cell,
    fmt,
    mem::replace,
    ops::Deref,
    ptr::{self, NonNull},
};

/// An object that waits, and has no thread.
pub trait Observer<T: State>: Send + Sync + Sized + 'static {
    /// `carrick_mem::Ref<Self>`, which this crate can't name.
    type Ref: Keep<Self>;
    /// Runs once for each grant, at this CPU's next drain point, holding no lock. It may take any
    /// spinlock, and may enrol again. It can't sleep, wait or allocate. An object that waits twice
    /// for one type of state needs a `Got` that says which.
    ///
    /// Two calls for one object may overlap: once it has enrolled again, another CPU may grant it
    /// and make the next call before this one has returned. So enrol last.
    ///
    /// **If the gate's `take` has only looked, what `got` says may be over by now,** because no lock is held here. Whoever goes by it takes
    /// its own lock first and looks again. What `take` has handed over, such as a slot, belongs to this object, and needs no second look.
    ///
    /// [`crate::DrainList::run`] may never end if an object enrols again at a gate that stays ready.
    fn granted(this: &Self::Ref, at: &mut At<'_, Drain>, got: T::Got);
}
/// A counted pointer, which a node can hold on to. One CPU may take a count, and another give it
/// back.
///
/// # Safety
/// The object neither moves nor goes away while a clone exists. `into_raw` keeps its count, until
/// `from_raw` takes it back.
pub unsafe trait Keep<O>: Clone + Send + Deref<Target = O> {
    fn into_raw(self) -> NonNull<O>;
    /// # Safety
    /// `raw` came from `into_raw`, and this is its only use.
    unsafe fn from_raw(raw: NonNull<O>) -> Self;
}

// SAFETY: it's there for ever, and never moves.
unsafe impl<O: Sync + 'static> Keep<O> for &'static O {
    fn into_raw(self) -> NonNull<O> {
        NonNull::from(self)
    }
    unsafe fn from_raw(raw: NonNull<O>) -> Self {
        // SAFETY: the caller's.
        unsafe { raw.as_ref() }
    }
}

/// A place in a gate's queue. An object that waits has one as a field for each thing it waits for.
///
/// If more than one CPU may change an object's wait, give the object a lock of its own: two CPUs
/// enrolling one node stop the kernel.
///
/// The errand may be left behind on another CPU's list, which nobody else can touch, and the gate may
/// go away meanwhile. So what the errand needs is under a lock of the node's own.
#[repr(C)]
pub struct Node<T: State, L: Spin, P: Platform> {
    /// First, so that a pointer to it is a pointer to the node.
    errand: Errand,
    place: Place<T, L, P>,
    stage: Locked<Stage<T>, NodeL, P>,
}
// SAFETY: `place` is reached under the lock of the gate that has it in its queue, or else under
// `stage`'s. The errand belongs to the CPU that has it on its list, and otherwise to whoever holds
// `stage`'s lock.
unsafe impl<T: State, L: Spin, P: Platform> Send for Node<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: State, L: Spin, P: Platform> Sync for Node<T, L, P> {}

/// Where a node is. Every stage but `Free` holds one count on the node's owner. The README has the
/// steps between them.
enum Stage<T: State> {
    Free,
    /// In a gate's queue.
    Waiting(Count<T>),
    /// It has a result, and its errand is on a list.
    Granted(Count<T>, T::Got),
    /// It was withdrawn after a grant. Its errand is still on a list, with nothing to do.
    Withdrawn(Count<T>),
    /// It was withdrawn after a grant, and is in a queue again. Its errand is still on a list.
    Again(Count<T>),
}

/// One count on a node's owner, whose type is forgotten.
struct Count<T: State> {
    owner: NonNull<()>,
    /// Hands over the result, if there is one, and gives the count back.
    spend: unsafe fn(NonNull<()>, Option<Granted<'_, '_, T>>),
}
/// A result, and where [`Observer::granted`] runs.
type Granted<'a, 'c, T> = (<T as State>::Got, &'a mut At<'c, Drain>);
// SAFETY: a `Keep` is `Send`, and this is one.
unsafe impl<T: State> Send for Count<T> {}
impl<T: State> Count<T> {
    fn of<O: Observer<T>>(owner: O::Ref) -> Self {
        Count {
            owner: owner.into_raw().cast(),
            spend: |owner, granted| {
                // SAFETY: `owner` came from `into_raw` above, and `spend` uses it once.
                let this = unsafe { O::Ref::from_raw(owner.cast()) };
                if let Some((got, at)) = granted {
                    O::granted(&this, at, got)
                }
                #[cfg(carrick_planted)]
                if wrong!(CountNeverGivenBack) {
                    #[expect(clippy::mem_forget, reason = "that's the mistake")]
                    core::mem::forget(this)
                }
            },
        }
    }
    /// Its last count may take the owner away, and the node with it.
    fn spend(self, granted: Option<Granted<'_, '_, T>>) {
        // SAFETY: a count is made once, and this takes it.
        unsafe { (self.spend)(self.owner, granted) }
    }
}

impl<T: State, L: Spin, P: Platform> Node<T, L, P> {
    pub fn new() -> Self {
        Node {
            errand: Errand {
                next: Cell::new(None),
                run: Self::run,
            },
            place: Place::new(),
            stage: Locked::new(Stage::Free),
        }
    }

    /// Joins the queue of `gate`, in an object that `owner` keeps alive.
    pub(crate) fn enrol<O: Observer<T>, H: Level>(
        &self,
        at: &mut At<'_, H>,
        owner: O::Ref,
        gate: &Gate<T, L, P>,
        want: T::Want,
    ) {
        let _ = self.enrol_if::<O, H>(at, owner, gate, want, |_, _| true);
    }
    /// As [`Self::enrol`], but checks `keep(&state, &want)` under the gate's lock before
    /// inserting. If `keep` returns `false`, returns `false` without touching the node or queue.
    pub(crate) fn enrol_if<O: Observer<T>, H: Level>(
        &self,
        at: &mut At<'_, H>,
        owner: O::Ref,
        gate: &Gate<T, L, P>,
        want: T::Want,
        keep: impl FnOnce(&T, &T::Want) -> bool,
    ) -> bool {
        const { crate::gate::has_no_line::<T>() };
        #[cfg(carrick_planted)]
        let looked =
            wrong!(ObjectChecksThenEnrols) && !gate.hold(at, |w, _| w.may_go(gate.shared(), &want));
        let mut owner = Some(owner);
        let (enrolled_ok, old) = gate.hold_raw(at, |w, at| {
            if !keep(&w.state, &want) {
                return (false, None);
            }
            let count = Count::of::<O>(crate::must(owner.take(), "keep runs at most once"));
            #[cfg(carrick_planted)]
            if wrong!(NodeTakesNoCount) {
                // SAFETY: none. That's the mistake.
                drop(unsafe { O::Ref::from_raw(count.owner.cast()) });
            }
            #[cfg(carrick_planted)]
            let lawless = looked || wrong!(ObjectNobodyChecks);
            #[cfg(not(carrick_planted))]
            let lawless = false;
            // Asked before it joins, because a FIFO gate lets nobody go past its queue.
            let goes = w.may_go(gate.shared(), &want);
            let old = self.stage.hold(at, |stage, _| {
                let (next, old) = match replace(stage, Stage::Free) {
                    Stage::Free => (Stage::Waiting(count), None),
                    Stage::Withdrawn(old) => (Stage::Again(count), Some(old)),
                    Stage::Waiting(_) | Stage::Granted(..) | Stage::Again(_) => {
                        stop("O2: a node was enrolled twice")
                    }
                };
                *stage = next;
                // SAFETY: it was in no queue. The count keeps the owner where it is, and the node
                // with it, until the node has left this queue.
                unsafe { w.queue_up(gate, &self.place, Who::Object(self), want) };
                enrolled::<P>(1);
                old
            });
            if !lawless && goes {
                // SAFETY: it has just joined, and nothing below uses it.
                unsafe { w.goes_as_it_comes(gate.shared(), at, NonNull::from(&self.place)) }
            }
            (true, old)
        });
        // One count is enough, and it is the new owner's.
        if let Some(old) = old {
            old.spend(None)
        }
        enrolled_ok
    }

    /// Takes it out of the queue of `gate`, or takes back a result that isn't handed over yet.
    pub(crate) fn withdraw<H: Level>(
        &self,
        at: &mut At<'_, H>,
        gate: &Gate<T, L, P>,
    ) -> Option<T::Got> {
        let (count, got) = gate.hold_raw(at, |w, at| {
            let (count, got, was_first) = self.stage.hold(at, |stage, _| {
                let (next, count, got, was_first) = match replace(stage, Stage::Free) {
                    Stage::Waiting(count) => {
                        let first = self.leave(w, gate);
                        (Stage::Free, Some(count), None, first)
                    }
                    Stage::Again(count) => {
                        let first = self.leave(w, gate);
                        (Stage::Withdrawn(count), None, None, first)
                    }
                    #[cfg(carrick_planted)]
                    Stage::Granted(count, got) if wrong!(ObjectRunsTwice) => {
                        #[expect(clippy::disallowed_methods, reason = "that's the mistake")]
                        // SAFETY: none, for the same reason.
                        let copy = unsafe { ptr::read(&got) };
                        (Stage::Granted(count, got), None, Some(copy), false)
                    }
                    #[cfg(carrick_planted)]
                    Stage::Granted(count, _) if wrong!(ResultDropped) => {
                        (Stage::Withdrawn(count), None, None, false)
                    }
                    #[cfg(carrick_planted)]
                    Stage::Granted(count, got) if wrong!(WithdrawFreesALinkedNode) => {
                        (Stage::Free, Some(count), Some(got), false)
                    }
                    Stage::Granted(count, got) => (Stage::Withdrawn(count), None, Some(got), false),
                    other @ (Stage::Free | Stage::Withdrawn(_)) => (other, None, None, false),
                };
                *stage = next;
                (count, got, was_first)
            });
            if was_first {
                w.settle(gate.shared(), at);
            }
            (count, got)
        });
        // The caller borrows the node from somebody, so this isn't the last count.
        if let Some(count) = count {
            count.spend(None)
        }
        got
    }
    /// With both locks held. True if leaving the head of a FIFO queue.
    fn leave(&self, w: &mut Waiting<T, L, P>, gate: &Gate<T, L, P>) -> bool {
        self.must_be_in(w, gate);
        let was_first = w.is_fifo_head(&self.place);
        // SAFETY: it is in this queue, and we hold the lock.
        unsafe { w.leave(&self.place) };
        enrolled::<P>(-1);
        was_first
    }

    /// The gate has taken it out of its queue, and hands over the result.
    ///
    /// Its errand may be on another CPU's list already. As soon as the node's own lock opens, that CPU
    /// may run it, and free the object with the node, before we have returned. So this gets a pointer.
    ///
    /// # Safety
    /// `this` was in the queue of a gate whose lock is held.
    pub(crate) unsafe fn grant(this: *const Self, at: &mut At<'_, L>, got: T::Got) {
        let grant = |stage: &mut Stage<T>, _: &mut At<'_, NodeL>| {
            let (count, listed) = match replace(stage, Stage::Free) {
                Stage::Waiting(count) => (count, false),
                Stage::Again(count) => (count, true),
                Stage::Free | Stage::Granted(..) | Stage::Withdrawn(_) => {
                    stop("O1: a node was granted that didn't wait")
                }
            };
            *stage = Stage::Granted(count, got);
            enrolled::<P>(-1);
            if !listed || wrong!(ObjectLinkedTwice) {
                // SAFETY: it is on no list, and the count keeps it valid until it has run. The
                // pointer is to the whole node. Pushing doesn't sleep.
                unsafe { P::drain_list(|list| list.push(NonNull::from(&*this).cast())) }
            }
        };
        // SAFETY: its count keeps it until the lock opens.
        unsafe { Locked::hold_and_part(&raw const (*this).stage, at, grant) }
    }

    /// # Safety
    /// The errand of a node, which `grant` put on a list, now taken off it.
    unsafe fn run(errand: NonNull<Errand>, at: &mut At<'_, Drain>) {
        let node = errand.cast::<Self>().as_ptr();
        #[cfg(carrick_planted)]
        if wrong!(AnErrandFollowsItsGate) {
            // SAFETY: none. That's the mistake.
            unsafe { &*(*node).place.home() }.hold(at, |_, _| ())
        }
        let look = |stage: &mut Stage<T>, _: &mut At<'_, NodeL>| {
            let (next, count, got) = match replace(stage, Stage::Free) {
                Stage::Granted(count, got) => (Stage::Free, Some(count), Some(got)),
                Stage::Withdrawn(count) => (Stage::Free, Some(count), None),
                #[cfg(carrick_planted)]
                Stage::Again(count) if wrong!(ErrandTakesTheNewCount) => {
                    (Stage::Free, Some(count), None)
                }
                Stage::Again(count) => (Stage::Waiting(count), None, None),
                Stage::Free | Stage::Waiting(_) => stop("O3: an errand ran that wasn't listed"),
            };
            *stage = next;
            (count, got)
        };
        // SAFETY: `grant` pushed a pointer to the whole node. A listed node holds a count, so it is
        // still there. If it waits again, that count isn't ours, and it may go when the lock opens.
        let (count, got) = unsafe { Locked::hold_and_part(&raw const (*node).stage, at, look) };
        // From here on, somebody else may grant the node, or take it away.
        if let Some(count) = count {
            #[cfg(carrick_planted)]
            if wrong!(ClearsAfterGranted) {
                count.spend(got.map(|got| (got, &mut *at)));
                // SAFETY: none. That's the mistake.
                return unsafe { &(*node).stage }.hold(at, |stage, _| {
                    #[expect(clippy::mem_forget, reason = "the count has been given back already")]
                    core::mem::forget(replace(stage, Stage::Free))
                });
            }
            count.spend(got.map(|got| (got, at)))
        }
    }

    /// With the lock of `gate` held, whose queue `w` is.
    pub(crate) fn check(
        &self,
        w: &Waiting<T, L, P>,
        gate: &Gate<T, L, P>,
        at: &mut At<'_, L>,
        out: &mut dyn fmt::Write,
    ) -> Waits {
        self.stage.hold(at, |stage, _| match stage {
            Stage::Free | Stage::Withdrawn(_) => Waits::No,
            Stage::Waiting(_) | Stage::Again(_) => {
                self.must_be_in(w, gate);
                // SAFETY: it is in this queue, and we hold the lock.
                unsafe { w.look(gate.shared(), &self.place, out) }
            }
            Stage::Granted(..) => {
                say(out, "nothing: it was granted, and it never ran");
                Waits::Overlooked
            }
        })
    }
    /// Where it waits, or has waited last. Null if it never has.
    pub(crate) fn home(&self) -> *const Gate<T, L, P> {
        self.place.home()
    }
    /// Its home is compared and never followed: that gate may have moved or gone. This gate's own
    /// queue is asked for it too, because `mem::replace` or `mem::swap` can put another
    /// gate at the same address. The queue check alone is what keeps this memory-safe (a moved
    /// gate takes its queue with it); the address check is a rule we chose to stop on.
    fn must_be_in(&self, w: &Waiting<T, L, P>, gate: &Gate<T, L, P>) {
        check(
            ptr::eq(self.place.home(), gate) || wrong!(SkipsHomeCheck),
            "O4: a node waits at another address than this gate's",
        );
        check(
            w.has(&self.place) || wrong!(SkipsQueueCheck),
            "O4: a node isn't in this gate's queue",
        );
    }
}
/// This CPU's count of enrolled nodes changes by `by`.
fn enrolled<P: Platform>(by: isize) {
    // SAFETY: counting doesn't sleep.
    unsafe { P::drain_list(|list| list.count(by)) }
}
impl<T: State, L: Spin, P: Platform> Default for Node<T, L, P> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T: State, L: Spin, P: Platform> Drop for Node<T, L, P> {
    fn drop(&mut self) {
        let free = self.stage.last_look(|stage| matches!(stage, Stage::Free));
        check(free, "O2: an object went away while its node was in use")
    }
}
