//! Locks. Each is a closure, so `?` can't skip the release.
use crate::{
    At, AtomU64, Current, Ended, Gate, LayoutL, Level, MaySleep, MayWaitForever, ObjectL, Platform,
    Prompt, RawLock, Slot, State, Until,
};
use core::{
    marker::PhantomData,
    sync::atomic::Ordering::{Acquire, Relaxed, Release},
};

/// What must hold whenever a lock opens. A lock with nothing to restore says so.
pub trait Law {
    fn settle<L: Level>(&mut self, at: &mut At<'_, L>);
}

/// A spinlock and what it guards.
pub struct Locked<T, L: Level, P: Platform> {
    raw: P::Lock,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
}
// SAFETY: `value` is reached only while `raw` is held.
unsafe impl<T: Send, L: Level, P: Platform> Send for Locked<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send, L: Level, P: Platform> Sync for Locked<T, L, P> {}

/// These two have bodies already, from `spikes/wait`: the compiler only checks the lock order in a
/// closure that something calls.
impl<T: Law, L: Level, P: Platform> Locked<T, L, P> {
    pub fn new(value: T) -> Self {
        const {
            assert!(
                L::RANK > crate::Drain::RANK,
                "a spinlock at a level that may sleep"
            )
        };
        Locked {
            raw: P::Lock::new(),
            value: P::Cell::new(value),
            level: PhantomData,
        }
    }
    pub fn with<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        const {
            assert!(
                L::RANK > crate::Drain::RANK,
                "a spinlock at a level that may sleep"
            )
        };
        let mut inner = at.take::<L>();
        if P::Lock::ONE {
            todo!("if `H` is a spinlock's level, this lock is held already")
        }
        // SAFETY: `at` says that this order is right.
        unsafe {
            self.raw.hold(|| {
                self.value.with(|v| {
                    let v = &mut *v;
                    let r = f(v, &mut inner);
                    v.settle(&mut inner);
                    r
                })
            })
        }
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
        todo!()
    }
    pub fn with<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        until: Until,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> Result<R, Ended> {
        let inner = at.take::<L>();
        todo!()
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
        todo!()
    }
    pub fn read<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        f: impl FnOnce(&T, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        let inner = at.take::<LayoutL>();
        todo!()
    }
    pub fn write<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        f: impl FnOnce(&mut T, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        let inner = at.take::<LayoutL>();
        todo!()
    }
}

/// Who holds a sleeping lock.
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
        todo!()
    }
    fn take(&mut self, want: &Share) {
        todo!()
    }
}
impl Prompt for Turn {}

/// Test and set. In a queued lock, the host could stop the CPU that is next in line.
pub struct SpinLock<P: Platform>(P::U64);
impl<P: Platform> SpinLock<P> {
    pub fn new() -> Self {
        SpinLock(P::U64::new(0))
    }
    /// `relax` is told how long it has been spinning.
    /// # Safety
    /// Only `carrick-sync` calls it.
    pub unsafe fn hold_with<R>(&self, relax: impl Fn(u32), f: impl FnOnce() -> R) -> R {
        let mut n = 0;
        while self.0.cas(0, 1, Acquire, Relaxed).is_err() {
            while self.0.load(Relaxed) != 0 {
                relax(n);
                n = n.saturating_add(1);
            }
        }
        let r = f();
        self.0.store(0, Release);
        r
    }
}
impl<P: Platform> Default for SpinLock<P> {
    fn default() -> Self {
        Self::new()
    }
}
