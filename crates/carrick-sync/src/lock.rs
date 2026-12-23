//! Locks. Each is a closure, so `?` can't skip the release.
use crate::{
    At, AtomU64, Current, Ended, Gate, LayoutL, Level, MaySleep, MayWaitForever, ObjectL, Platform,
    Prompt, RawLock, Slot, Spin, State, Until, drain::queue_woken, level::spins, order, wrong,
};
use core::{
    marker::PhantomData,
    ptr,
    sync::atomic::Ordering::{Acquire, Relaxed, Release},
};

/// What must hold whenever a lock opens. A lock with nothing to restore says so.
pub trait Law {
    fn settle<L: Level>(&mut self, at: &mut At<'_, L>);
}

/// A monotonic creation number so loom replays always lock pairs in the same order, even when
/// heap addresses shift between replays while other tests allocate beside them.
#[cfg(test)]
static NEXT_LOCK_KEY: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A spinlock and what it guards.
pub struct Locked<T, L: Spin, P: Platform> {
    raw: P::Lock,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
    #[cfg(test)]
    key: u64,
}
// SAFETY: `value` is reached only while `raw` is held.
unsafe impl<T: Send, L: Spin, P: Platform> Send for Locked<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send, L: Spin, P: Platform> Sync for Locked<T, L, P> {}

impl<T: Law, L: Spin, P: Platform> Locked<T, L, P> {
    pub fn with<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        self.hold(at, |v, at| {
            let r = f(v, at);
            v.settle(at);
            r
        })
    }
}
impl<T, L: Spin, P: Platform> Locked<T, L, P> {
    pub fn new(value: T) -> Self {
        Locked {
            raw: P::Lock::new(),
            value: P::Cell::new(value),
            level: PhantomData,
            #[cfg(test)]
            key: NEXT_LOCK_KEY.fetch_add(1, Relaxed),
        }
    }
    /// `with`, for this crate's own values, which keep their law themselves.
    pub(crate) fn hold<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        // SAFETY: the reference is good until this returns.
        unsafe { Self::hold_and_part(self, at, f) }
    }
    /// `hold`, for a lock that may be freed as soon as it opens. So this gets a pointer, as
    /// [`crate::Word`]'s `park` does: beside the lock and the value there may be padding.
    ///
    /// # Safety
    /// `this` is valid until the lock opens.
    pub(crate) unsafe fn hold_and_part<H: Level, R>(
        this: *const Self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        let mut inner = at.take::<L>();
        // SAFETY: the caller's. All of both is in cells, and nobody uses them once the lock is open.
        let (raw, value) = unsafe { (&(*this).raw, &(*this).value) };
        let r = shut::<H, P, R>(raw, || {
            // SAFETY: we hold `raw`.
            value.with(|v| f(unsafe { &mut *v }, &mut inner))
        });
        queue_woken::<H, P>(at);
        r
    }
    /// Two locks of one level, in the order of their addresses. If they are the same one, `f` gets
    /// it once.
    ///
    /// Under `cfg(test)`, locks are ordered by creation number instead: loom needs every replay of
    /// a scenario to make the same choices, and addresses can shift between replays while other
    /// tests allocate beside them. Shipping code keeps ordering by address, where a gate cannot
    /// move while its lock is held.
    pub(crate) fn hold_pair<H: Level, R>(
        &self,
        other: &Self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, Option<&mut T>, &mut At<'_, L>) -> R,
    ) -> R {
        if ptr::eq(self, other) && !wrong!(LocksOneGateTwice) {
            return self.hold(at, |a, at| f(a, None, at));
        }
        let mut inner = at.take::<L>();
        let in_order = if wrong!(LocksPairInCallOrder) {
            true
        } else {
            self.before(other)
        };
        let (first, second) = if in_order {
            (self, other)
        } else {
            (other, self)
        };
        let r = shut::<H, P, R>(&first.raw, || {
            shut::<L, P, R>(&second.raw, || {
                self.value.with(|a| {
                    other.value.with(|b| {
                        // SAFETY: we hold both locks, and they guard two different values.
                        let (a, b) = unsafe { (&mut *a, &mut *b) };
                        f(a, Some(b), &mut inner)
                    })
                })
            })
        });
        queue_woken::<H, P>(at);
        r
    }
    /// Orders two distinct locks consistently. See [`Self::hold_pair`].
    fn before(&self, other: &Self) -> bool {
        #[cfg(test)]
        {
            self.key < other.key
        }
        #[cfg(not(test))]
        {
            ptr::from_ref(self) < ptr::from_ref(other)
        }
    }
    /// For a destructor, which has the value to itself.
    pub(crate) fn last_look<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: we have the only reference.
        self.value.with(|v| f(unsafe { &mut *v }))
    }
}
/// Runs `f` with the lock held. If all spinlocks are one, and `H` says that we hold one, then we hold
/// this one already.
fn shut<H: Level, P: Platform, R>(raw: &P::Lock, f: impl FnOnce() -> R) -> R {
    if P::Lock::ONE && spins::<H>() && !wrong!(LocksTheOneLockTwice) {
        f()
    } else {
        // SAFETY: the callers' tokens allow this lock. All that `f` has is a token at `L`, which can't
        // sleep, or take an earlier lock.
        unsafe { raw.hold(f) }
    }
}

/// A lock whose holder may sleep for ever. First come, first served.
pub struct Mutex<T, L: MayWaitForever, P: Platform> {
    turn: Gate<Turn, ObjectL, P>,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
}
// SAFETY: `value` is reached only by whoever has the turn.
unsafe impl<T: Send, L: MayWaitForever, P: Platform> Send for Mutex<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send, L: MayWaitForever, P: Platform> Sync for Mutex<T, L, P> {}

impl<T, L: MayWaitForever, P: Platform> Mutex<T, L, P> {
    pub fn new(value: T) -> Self {
        Mutex {
            turn: Gate::new(Turn::default()),
            value: P::Cell::new(value),
            level: PhantomData,
        }
    }
    pub fn with<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        until: Until,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> Result<R, Ended> {
        if self.turn.try_briefly(at, &Share::Write).is_none() {
            self.turn.wait(at, me, Share::Write, until)?;
        }
        let mut inner = at.take::<L>();
        // SAFETY: the turn is ours alone.
        let r = self.value.with(|v| f(unsafe { &mut *v }, &mut inner));
        self.turn.with(at, |t, _| t.give_back(Share::Write));
        Ok(r)
    }
}

/// A lock whose holder is prompt, so taking it can't fail. First come, first served.
pub struct RwMutex<T, L: MaySleep, P: Platform> {
    turn: Gate<Turn, ObjectL, P>,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
}
// SAFETY: `value` is reached only by whoever has a turn, and shared turns only read it.
unsafe impl<T: Send, L: MaySleep, P: Platform> Send for RwMutex<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync, L: MaySleep, P: Platform> Sync for RwMutex<T, L, P> {}

/// Only at `LayoutL`, the one level whose holder may sleep but can't wait for ever.
impl<T, P: Platform> RwMutex<T, LayoutL, P> {
    pub fn new(value: T) -> Self {
        RwMutex {
            turn: Gate::new(Turn::default()),
            value: P::Cell::new(value),
            level: PhantomData,
        }
    }
    pub fn read<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        f: impl FnOnce(&T, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        self.with_turn(at, me, Share::Read, |at| {
            // SAFETY: the turn is ours, and whoever else has one only reads.
            self.value.read(|v| f(unsafe { &*v }, at))
        })
    }
    pub fn write<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        f: impl FnOnce(&mut T, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        self.with_turn(at, me, Share::Write, |at| {
            // SAFETY: the turn is ours alone.
            self.value.with(|v| f(unsafe { &mut *v }, at))
        })
    }
    fn with_turn<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        share: Share,
        f: impl FnOnce(&mut At<'_, LayoutL>) -> R,
    ) -> R {
        if self.turn.try_briefly(at, &share).is_none() {
            self.turn.wait_prompt(at, me, share);
        }
        let r = f(&mut at.take::<LayoutL>());
        self.turn.with(at, |t, _| t.give_back(share));
        r
    }
}

/// Who holds a sleeping lock.
#[derive(Default)]
struct Turn {
    readers: u32,
    writer: bool,
}
#[derive(Clone, Copy, Debug)]
enum Share {
    Read,
    Write,
}
impl State for Turn {
    type Want = Share;
    type Got = ();
    const NAME: &'static str = "a sleeping lock";
    const FIFO: bool = true;
    fn ready(&self, want: &Share) -> bool {
        match want {
            Share::Read => !self.writer,
            Share::Write => !self.writer && self.readers == 0,
        }
    }
    fn take(&mut self, want: &Share) {
        match want {
            Share::Read => self.readers += 1,
            Share::Write => self.writer = true,
        }
    }
}
impl Turn {
    fn give_back(&mut self, share: Share) {
        match share {
            Share::Read => self.readers -= 1,
            Share::Write => self.writer = false,
        }
    }
}
impl Prompt for Turn {}

/// Test and set. In a queued lock, the host could stop the CPU that is next in line. But whoever waits says so,
/// and whoever comes after that lets them go first, for a moment. So a CPU that takes the lock again and again
/// can't shut the others out.
pub struct SpinLock<P: Platform> {
    held: P::U64,
    /// Somebody has looked in vain, and still waits. Only a hint: it guards nothing.
    wanted: P::U64,
}
impl<P: Platform> SpinLock<P> {
    /// How often a CPU looks before it stops being polite. It's far longer than a CPU that runs takes to see
    /// the open lock, and short beside the time for which the host may have stopped one.
    const PATIENCE: u32 = if cfg!(test) { 1 } else { 50 };
    pub fn new() -> Self {
        SpinLock {
            held: P::U64::new(0),
            wanted: P::U64::new(0),
        }
    }
    /// `relax` is told how long it has been spinning.
    ///
    /// # Safety
    /// As for [`RawLock::hold`].
    pub unsafe fn hold_with<R>(&self, relax: impl Fn(u32), f: impl FnOnce() -> R) -> R {
        let mut n = 0;
        while n < Self::PATIENCE && self.wanted.load(Relaxed) != 0 {
            relax(n);
            n += 1;
        }
        let mut said = false;
        while self.held.cas(0, 1, Acquire, Relaxed).is_err() {
            loop {
                // Again and again, because whoever gets in takes it back, for all of us.
                if self.wanted.load(Relaxed) == 0 {
                    self.wanted.store(1, Relaxed);
                    said = true;
                }
                if self.held.load(Relaxed) == 0 {
                    break;
                }
                relax(n);
                n = n.saturating_add(1);
            }
        }
        if said {
            self.wanted.store(0, Relaxed);
        }
        let r = f();
        self.held.store(0, order!(Release, UnlockRelaxed));
        r
    }
}
impl<P: Platform> Default for SpinLock<P> {
    fn default() -> Self {
        Self::new()
    }
}
