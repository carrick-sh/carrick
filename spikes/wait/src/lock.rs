//! Lock order checked by the compiler, and a lock whose law runs before it opens (`core.md` 5).
use crate::word::Batch;
use crate::{AtomU64, Platform, RawLock, Slot, bug};
use core::marker::PhantomData;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

pub trait Level {
    const RANK: u8;
}
pub trait MaySleep: Level {}
pub trait MayWaitForever: MaySleep {}

/// "The latest lock I hold is L." Only this crate makes one below `Top`.
pub struct At<'c, L: Level>(PhantomData<(&'c mut (), *mut L)>);
impl At<'_, level::Top> {
    /// Kernel entry, with nothing held.
    pub fn top() -> Self {
        At(PhantomData)
    }
}

pub mod level {
    use super::*;
    macro_rules! levels { ($($name:ident = $rank:literal $(: $($t:ident),+)?;)*) => { $(
        pub struct $name;
        impl Level for $name { const RANK: u8 = $rank; }
        $($(impl $t for $name {})+)?
    )* } }
    levels! {
        Top = 0: MaySleep, MayWaitForever;
        LayoutL = 20: MaySleep;
        SignalsL = 40;
        MembersL = 50;
        ObjectL = 60;
        TimerL = 85; // not in the design, which keeps timers under the CPU's own lock (90)
    }
}

pub(crate) trait Law<P: Platform> {
    /// Restore what must hold when the lock opens. Threads to run go into `run`.
    fn settle(&mut self, run: &mut Batch<P>);
}

pub(crate) struct Locked<V, L, P: Platform> {
    raw: P::Lock,
    value: P::Cell<V>,
    level: PhantomData<fn() -> L>,
}
// SAFETY: `value` is only reached inside `raw.hold`.
unsafe impl<V: Send, L, P: Platform> Sync for Locked<V, L, P> {}
unsafe impl<V: Send, L, P: Platform> Send for Locked<V, L, P> {}

impl<V: Law<P>, L: Level, P: Platform> Locked<V, L, P> {
    pub fn new(v: V) -> Self {
        Locked { raw: P::Lock::new(), value: P::Cell::new(v), level: PhantomData }
    }

    pub fn with<H: Level, R>(&self, _at: &mut At<H>, f: impl FnOnce(&mut V, &mut At<L>) -> R) -> R {
        const { assert!(H::RANK < L::RANK, "lock taken out of order") };
        let mut run = Batch::new();
        let r = self.raw.hold(|| {
            let r = self.value.with(|v| {
                // SAFETY: we hold `raw`.
                let v = unsafe { &mut *v };
                let r = f(v, &mut At(PhantomData));
                v.settle(&mut run);
                r
            });
            if !P::queue_late() {
                run.queue()
            }
            r
        });
        run.queue();
        r
    }

    /// Two locks of one level, in address order. If they are the same lock, `f` gets `None`.
    pub fn with_pair<H: Level, R>(&self, b: &Self, _at: &mut At<H>, f: impl FnOnce(&mut V, Option<&mut V>, &mut Batch<P>) -> R) -> R {
        const { assert!(H::RANK < L::RANK, "lock taken out of order") };
        let mut run = Batch::new();
        let r = {
            let body = || {
                self.value.with(|x| {
                    // SAFETY: we hold both locks, and `x` and `y` are different values.
                    let x = unsafe { &mut *x };
                    if core::ptr::eq(self, b) {
                        let r = f(x, None, &mut run);
                        x.settle(&mut run);
                        return r;
                    }
                    b.value.with(|y| {
                        let y = unsafe { &mut *y };
                        let r = f(x, Some(y), &mut run);
                        x.settle(&mut run);
                        y.settle(&mut run);
                        r
                    })
                })
            };
            if core::ptr::eq(self, b) && P::bug() != bug::LOCKS_ONE_GATE_TWICE {
                self.raw.hold(body)
            } else if core::ptr::from_ref(self) < core::ptr::from_ref(b) {
                self.raw.hold(|| b.raw.hold(body))
            } else {
                b.raw.hold(|| self.raw.hold(body))
            }
        };
        run.queue();
        r
    }
}

/// Test and set. `relax` is told how long it has been spinning.
pub struct SpinLock<P: Platform>(P::U64);
impl<P: Platform> SpinLock<P> {
    pub fn new() -> Self {
        SpinLock(P::U64::new(0))
    }
    pub fn hold_with<R>(&self, relax: impl Fn(u32), f: impl FnOnce() -> R) -> R {
        let mut n = 0;
        while self.0.cas(0, 1, Acquire, Relaxed).is_err() {
            while self.0.load(Relaxed) != 0 {
                relax(n);
                n = n.saturating_add(1);
            }
        }
        let r = f();
        self.0.store(0, if P::bug() == bug::UNLOCK_RELAXED { Relaxed } else { Release });
        r
    }
}
impl<P: Platform> Default for SpinLock<P> {
    fn default() -> Self {
        Self::new()
    }
}
