//! Which moments have come, for a page that shows programs the time.
//!
//! The kernel says "your time is over" to a thread by the counter of one CPU, and the thread may go on at another one, whose counter is a
//! little behind. So whoever writes such a page has to know the latest moment that anybody has heard of.
use crate::{AtomU64, Platform, Ticks};
use core::sync::atomic::Ordering::Relaxed;

/// The latest moment that the kernel has called over, for the whole machine. It only grows.
///
/// Whoever says that a moment has come says so here first. The thread that hears of it takes a lock after that, or is the same one, so it
/// finds this moment or a later one here, on every CPU. That's why no store here needs an order of its own.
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
    pub fn is_wanted(&self) {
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
        while latest < moment.0 {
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
