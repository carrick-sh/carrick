//! Which moments have come, for a page that shows programs the time.
//!
//! The kernel says "your time is over" to a thread by the counter of one CPU, and the thread may go on at another one, whose counter is a
//! little behind. So whoever writes such a page has to know the latest moment that anybody has heard of.
use crate::{AtomU64, Platform, Ticks};
use carrick_wire::wrong;
use core::sync::atomic::Ordering::Relaxed;

/// The latest moment that the kernel has called over, for one container. It only grows.
///
/// Whoever hears that a moment has come says so here first, before it does anything else: a thread whose wait is over, one that asks whether a
/// moment has come, and an object that waits for a time ([`Timed`](crate::Timed)). Anybody else hears of it only from one of these, by
/// something that has an order of its own: a lock, or a word in a program's memory. So they find this moment or a later one here, on every CPU,
/// and no store here needs an order for that.
pub struct Owed<P: Platform> {
    /// [`NOBODY`](Self::NOBODY) if no page shows the time. Then nobody pays for more than a look.
    latest: P::U64,
}
impl<P: Platform> Owed<P> {
    const NOBODY: u64 = 0;
    pub fn new() -> Self {
        Owed {
            latest: P::U64::new(Self::NOBODY),
        }
    }
    /// There is a page that shows the time from now on. Before any program runs.
    ///
    /// Each process whose program reads it says so. The others of its container may have heard of moments by then, and those stay.
    pub fn is_wanted(&self) {
        if wrong!(EachProcessBeginsAnew) {
            self.latest.store(1, Relaxed)
        }
        self.has_come_since(Self::NOBODY, Ticks(1))
    }
    /// This moment has come, and somebody is about to hear of it.
    pub fn has_come(&self, moment: Ticks) {
        let latest = self.latest.load(Relaxed);
        if latest != Self::NOBODY {
            self.has_come_since(latest, moment)
        }
    }
    fn has_come_since(&self, mut latest: u64, moment: Ticks) {
        while latest < moment.0 || wrong!(AnEarlierMomentWins) {
            match self.latest.cas(latest, moment.0, Relaxed, Relaxed) {
                Ok(_) => return,
                Err(now) => latest = now,
            }
        }
    }
    /// `None` if no page shows the time.
    pub fn latest(&self) -> Option<Ticks> {
        let latest = self.latest.load(Relaxed);
        (latest != Self::NOBODY).then_some(Ticks(latest))
    }
}
impl<P: Platform> Default for Owed<P> {
    fn default() -> Self {
        Self::new()
    }
}
