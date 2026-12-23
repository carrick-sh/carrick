//! A place where all threads of a test wait for each other, each on a CPU of its own. What happens at one moment, in
//! the middle of something, takes a [`Meeting`](carrick_bare::Meeting).
use core::sync::atomic::{
    AtomicU32,
    Ordering::{AcqRel, Acquire},
};

/// How many have come so far, to one meeting after another.
pub struct Barrier(AtomicU32);
impl Barrier {
    pub const fn new() -> Barrier {
        Barrier(AtomicU32::new(0))
    }
    /// Waits for the others on this CPU. True once `all` of them are here at once. If `stays` says no before that,
    /// it's as if this one had never come.
    ///
    /// **Whoever waits here keeps its CPU,** and nothing takes a CPU from kernel code. If another one sleeps until
    /// that CPU's clock says so, neither ever comes. So where anybody sleeps for a time, the others leave after a
    /// while, sleep for a moment and come again.
    pub fn come(&self, all: u32, mut stays: impl FnMut() -> bool) -> bool {
        let n = self.0.fetch_add(1, AcqRel);
        let complete = (n / all + 1) * all;
        while self.0.load(Acquire) < complete {
            if !stays() {
                let leave = |now| (now < complete).then(|| now - 1);
                return self.0.fetch_update(AcqRel, Acquire, leave).is_err();
            }
        }
        true
    }
}
impl Default for Barrier {
    fn default() -> Barrier {
        Barrier::new()
    }
}
