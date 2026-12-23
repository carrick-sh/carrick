//! How threads of a test meet, each on a CPU of its own.
use core::sync::atomic::{
    AtomicU32,
    Ordering::{AcqRel, Acquire},
};

/// How many have come so far, to one meeting after another.
pub struct Meeting(AtomicU32);
impl Meeting {
    pub const fn new() -> Meeting {
        Meeting(AtomicU32::new(0))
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
impl Default for Meeting {
    fn default() -> Meeting {
        Meeting::new()
    }
}
