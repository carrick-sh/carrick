//! Whether one carrier CPU's host thread is executing guest code, over time.
//!
//! The lane is a sequence: odd while the CPU is inside its guest run, even
//! outside it. Every entry and every exit advances it, so a reader can tell
//! both "in the guest now" and "was in the guest at some point since an
//! earlier reading" (#3638). Only this crate creates a lane, and only the
//! production run loop in it advances one. Another crate cannot build one:
//!
//! ```compile_fail,E0624
//! let lane = carrick_x86_cpl0_host::guest_run_lane::GuestRunLane::new();
//! ```
//!
//! nor enter one it was handed:
//!
//! ```compile_fail,E0624
//! fn forge(lane: &carrick_x86_cpl0_host::guest_run_lane::GuestRunLane) {
//!     let _running = lane.enter();
//! }
//! ```
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug)]
pub struct GuestRunLane(AtomicU64);

/// One reading of a [`GuestRunLane`], taken at the start of an interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GuestRunReading(u64);

impl GuestRunLane {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// The CPU is inside its guest run now.
    pub fn is_running(&self) -> bool {
        self.0.load(Ordering::Acquire) & 1 != 0
    }

    pub(crate) fn read(&self) -> GuestRunReading {
        GuestRunReading(self.0.load(Ordering::Acquire))
    }

    /// The CPU was inside its guest run at `since`, at some point after it,
    /// or is now. Any advance of the sequence is an entry or an exit, and
    /// either one brackets guest execution inside the interval.
    pub(crate) fn ran_since(&self, since: GuestRunReading) -> bool {
        since.0 & 1 != 0 || self.0.load(Ordering::Acquire) != since.0
    }

    /// Enter the guest run; the returned admission leaves it when dropped.
    pub(crate) fn enter(&self) -> GuestRunAdmission<'_> {
        let previous = self.0.fetch_add(1, Ordering::AcqRel);
        debug_assert_eq!(previous & 1, 0, "guest run lane entered twice");
        GuestRunAdmission(self)
    }
}

pub(crate) struct GuestRunAdmission<'a>(&'a GuestRunLane);

impl Drop for GuestRunAdmission<'_> {
    fn drop(&mut self) {
        self.0.0.fetch_add(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_entered_and_left_inside_the_interval_is_seen() {
        let lane = GuestRunLane::new();
        let before = lane.read();
        assert!(!lane.ran_since(before));
        drop(lane.enter());
        assert!(!lane.is_running());
        assert!(lane.ran_since(before));
    }

    #[test]
    fn a_run_held_across_the_interval_is_seen_at_both_ends() {
        let lane = GuestRunLane::new();
        let admission = lane.enter();
        let during = lane.read();
        assert!(lane.is_running());
        assert!(lane.ran_since(during));
        drop(admission);
        assert!(lane.ran_since(during));
        let after = lane.read();
        assert!(!lane.ran_since(after));
    }
}
