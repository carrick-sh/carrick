//! A piece of state, its lock and its waiters (GATE). Whoever changes the state hands each waiter
//! its result in the same lock hold.
use crate::{
    Alerts, At, Current, Drain, Ended, Law, Level, Locked, MaySleep, MayWaitForever, Platform,
    TimerL, Top, Word,
};
use core::{
    cell::Cell,
    fmt::Debug,
    marker::{PhantomData, PhantomPinned},
    ops::Deref,
    pin::Pin,
    ptr::NonNull,
};

/// Something to wait for.
pub trait State: Send + 'static {
    type Want: Copy + Debug + Send;
    type Got: Send;
    const NAME: &'static str;
    /// Nobody overtakes the first waiter.
    const FIFO: bool = false;
    /// May a waiter with this want go now? It may look only at `self` and `want`.
    fn ready(&self, want: &Self::Want) -> bool;
    /// Called only when `ready` has just said yes, under the same lock.
    fn take(&mut self, want: &Self::Want) -> Self::Got;
}
/// A state whose waiters never wait for a program or the host.
pub trait Prompt: State {}

/// The deadline is absolute, so waiting again after an interruption doesn't start it over.
#[derive(Clone, Copy, Debug, Default)]
pub struct Until {
    pub deadline: Option<Instant>,
    /// Alerts that end the wait. A kill always does.
    pub accept: Alerts,
}
/// A point on the platform's clock, in the platform's own unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(pub u64);

pub struct Gate<T: State, L: Level, P: Platform>(Locked<Waiting<T, L, P>, L, P>);

struct Waiting<T: State, L: Level, P: Platform> {
    state: T,
    first: *const Node<T, L, P>,
    last: *const Node<T, L, P>,
}
// SAFETY: it points at nodes that are reached only under the gate's lock.
unsafe impl<T: State, L: Level, P: Platform> Send for Waiting<T, L, P> {}
impl<T: State, L: Level, P: Platform> Law for Waiting<T, L, P> {
    /// Nobody is left waiting for something that is already true.
    fn settle<H: Level>(&mut self, at: &mut At<'_, H>) {
        todo!()
    }
}

impl<T: State, L: Level, P: Platform> Gate<T, L, P> {
    pub fn new(state: T) -> Self {
        todo!()
    }
    /// Looks at or changes the state. Waiters it satisfies are granted before the lock opens.
    pub fn with<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        self.0.with(at, |w, at| f(&mut w.state, at))
    }
    /// For calls that may not block. `None` means "not there", and nothing else.
    pub fn try_now<H: Level>(&self, at: &mut At<'_, H>, want: &T::Want) -> Option<T::Got> {
        let inner = at.take::<L>();
        todo!()
    }
    /// Sleeps until granted.
    pub fn wait<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
        until: Until,
    ) -> Result<T::Got, Ended> {
        let inner = at.take::<L>();
        todo!()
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
        let inner = at.take::<L>();
        todo!()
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
        let inner = at.take::<L>();
        todo!()
    }
    /// Changes the state, grants, then changes it back, in one hold (`FUTEX_WAKE`, `PulseEvent`).
    pub fn pulse<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        set: impl FnOnce(&mut T),
        clear: impl FnOnce(&mut T) -> R,
    ) -> R {
        let inner = at.take::<L>();
        todo!()
    }
    /// A `pulse` that `set` may refuse. The same hold then moves up to `n` of the waiters that
    /// `pick` gives a new want to `to`, which may be this gate, and says how many.
    ///
    /// Both gates must be in a table that is never freed.
    pub fn pulse_and_requeue<H: Level, R, E>(
        &'static self,
        to: &'static Self,
        at: &mut At<'_, H>,
        n: u32,
        set: impl FnOnce(&mut T) -> Result<(), E>,
        pick: impl Fn(&T::Want) -> Option<T::Want>,
        clear: impl FnOnce(&mut T) -> R,
    ) -> Result<(R, u32), E> {
        let inner = at.take::<L>();
        todo!()
    }

    /// An object joins the queue. Until it is granted or withdrawn, the node keeps `owner` alive.
    /// Nothing keeps the gate alive: dropping one with a node in it stops the kernel. `node` finds
    /// the node inside the owner, and must be on no other gate.
    pub fn enrol<O: Observer<T>, H: Level>(
        &self,
        at: &mut At<'_, H>,
        owner: &O::Ref,
        node: fn(&O) -> &Node<T, L, P>,
        want: T::Want,
    ) {
        let inner = at.take::<L>();
        todo!()
    }
    /// The node waits for nothing afterwards. If it was granted and [`Observer::granted`] hasn't
    /// been called yet, the result comes back here instead.
    pub fn withdraw<H: Level>(&self, at: &mut At<'_, H>, node: &Node<T, L, P>) -> Option<T::Got> {
        let inner = at.take::<L>();
        todo!()
    }
}

/// An object that waits, and has no thread.
pub trait Observer<T: State>: Send + Sync + Sized + 'static {
    /// `carrick_mem::Ref<Self>`, which this crate can't name.
    type Ref: Keep<Self>;
    /// Runs once for each grant, at this CPU's next drain point, holding no lock. It may take any
    /// spinlock, and may enrol again. It can't sleep, wait or allocate. An object that waits twice
    /// for one type of state needs a `Got` that says which.
    fn granted(this: &Self::Ref, at: &mut At<'_, Drain>, got: T::Got);
}
/// A counted pointer, which a node can hold on to.
///
/// # Safety
/// The object neither moves nor goes away while a clone exists. `into_raw` keeps its count, until
/// `from_raw` takes it back.
pub unsafe trait Keep<O>: Clone + Deref<Target = O> {
    fn into_raw(self) -> NonNull<O>;
    /// # Safety
    /// `raw` came from `into_raw`, and this is its only use.
    unsafe fn from_raw(raw: NonNull<O>) -> Self;
}

/// A place in a gate's queue. An object that waits has one as a field for each thing it waits for.
pub struct Node<T: State, L: Level, P: Platform> {
    errand: Errand,
    home: P::Ptr<Gate<T, L, P>>,
    inner: P::Cell<Inner<T, L, P>>,
    _pin: PhantomPinned,
}
struct Inner<T: State, L: Level, P: Platform> {
    prev: *const Node<T, L, P>,
    next: *const Node<T, L, P>,
    want: Option<T::Want>,
    got: Option<T::Got>,
}
// SAFETY: `inner` is reached only under the lock of the gate that `home` names.
unsafe impl<T: State, L: Level, P: Platform> Send for Node<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: State, L: Level, P: Platform> Sync for Node<T, L, P> {}
impl<T: State, L: Level, P: Platform> Node<T, L, P> {
    pub fn new() -> Self {
        todo!()
    }
}
impl<T: State, L: Level, P: Platform> Default for Node<T, L, P> {
    fn default() -> Self {
        Self::new()
    }
}

/// What one CPU does at its next drain point: granted objects, and objects whose last reference
/// went. Each is linked through itself, so adding one never allocates.
pub struct DrainList {
    first: Cell<Option<NonNull<Errand>>>,
    last: Cell<Option<NonNull<Errand>>>,
}
impl DrainList {
    pub const fn new() -> Self {
        DrainList {
            first: Cell::new(None),
            last: Cell::new(None),
        }
    }
    /// # Safety
    /// `errand` is on no list, and stays valid until its `run` is called.
    pub unsafe fn push(&self, errand: NonNull<Errand>) {
        todo!()
    }
    /// Runs until the list is empty. False if it was empty already.
    pub fn run(&self, at: &mut At<'_, Drain>) -> bool {
        todo!()
    }
}
impl Default for DrainList {
    fn default() -> Self {
        Self::new()
    }
}
/// The link, and what to do with whatever holds it.
pub struct Errand {
    pub next: Cell<Option<NonNull<Errand>>>,
    pub run: unsafe fn(NonNull<Errand>, &mut At<'_, Drain>),
}

/// The clock is a gate too: a timer claims its thread under the clock's lock.
pub struct Clock {
    now: Instant,
}
impl Clock {
    pub const fn new(now: Instant) -> Clock {
        Clock { now }
    }
}
impl State for Clock {
    type Want = Instant;
    type Got = ();
    const NAME: &'static str = "the clock";
    fn ready(&self, deadline: &Instant) -> bool {
        self.now >= *deadline
    }
    fn take(&mut self, _: &Instant) {}
}
pub type Timers<P> = Gate<Clock, TimerL, P>;
impl<P: Platform> Timers<P> {
    /// Everything that is due by `now` is granted.
    pub fn tick<H: Level>(&self, at: &mut At<'_, H>, now: Instant) {
        todo!()
    }
}

/// One of several things that a thread waits for. It keeps its own result.
pub struct Watch<'g, T: State, L: Level, P: Platform> {
    gate: &'g Gate<T, L, P>,
    node: Node<T, L, P>,
    word: PhantomData<&'g Word<P>>,
}
impl<'g, T: State, L: Level, P: Platform> Watch<'g, T, L, P> {
    pub fn new(gate: &'g Gate<T, L, P>, me: &Current<'g, P>, want: T::Want) -> Self {
        todo!()
    }
    pub fn got(self: Pin<&Self>) -> Option<T::Got> {
        todo!()
    }
}
/// A [`Watch`] with its type forgotten.
pub trait Watched<P: Platform>: sealed::Sealed {}
impl<T: State, L: Level, P: Platform> Watched<P> for Watch<'_, T, L, P> {}
impl<T: State, L: Level, P: Platform> sealed::Sealed for Watch<'_, T, L, P> {}
mod sealed {
    pub trait Sealed {}
}

/// Waits for whichever comes first, and says which. It looks at every gate before it looks at the
/// alerts.
pub fn wait_any<P: Platform>(
    at: &mut At<'_, Top>,
    me: &Current<'_, P>,
    set: &[Pin<&dyn Watched<P>>],
    until: Until,
) -> Result<usize, Ended> {
    todo!()
}
