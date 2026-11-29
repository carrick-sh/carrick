//! A per-thread lock-order probe for host tests (#3191): it counts the
//! run-queue (slot) and timer-index locks a thread takes while it holds a
//! futex bucket. The rule the wake side keeps is that a bucket holder takes
//! no other lock, so a futex wake's witness starts the probe, runs the wake
//! through its production entry, and asserts that nothing was taken under
//! the bucket while the wake's placement did take its slot lock.
//!
//! Compiled only into host test builds (`test` or the `host-test`
//! feature); every hook is an empty inline function elsewhere, so guest
//! images carry none of it.

/// What one thread took since the probe's `begin`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Taken {
    /// Slot run-queue locks taken while this thread held a futex bucket.
    pub slot_under_bucket: u32,
    /// Timer-index locks taken while this thread held a futex bucket.
    pub timer_under_bucket: u32,
    /// Every slot run-queue lock taken, bucket held or not.
    pub slot: u32,
    /// Every timer-index lock taken, bucket held or not.
    pub timer: u32,
}

#[cfg(all(any(test, feature = "host-test"), not(target_os = "none")))]
mod probe {
    use super::Taken;
    use core::cell::Cell;

    std::thread_local! {
        static HELD_BUCKETS: Cell<u32> = const { Cell::new(0) };
        static TAKEN: Cell<Taken> = const {
            Cell::new(Taken {
                slot_under_bucket: 0,
                timer_under_bucket: 0,
                slot: 0,
                timer: 0,
            })
        };
    }

    pub fn begin() {
        TAKEN.with(|taken| taken.set(Taken::default()));
    }

    pub fn taken() -> Taken {
        TAKEN.with(Cell::get)
    }

    pub(crate) fn bucket_acquired() {
        HELD_BUCKETS.with(|held| held.set(held.get().saturating_add(1)));
    }

    pub(crate) fn bucket_released() {
        HELD_BUCKETS.with(|held| held.set(held.get().saturating_sub(1)));
    }

    fn under_bucket() -> bool {
        HELD_BUCKETS.with(Cell::get) != 0
    }

    pub(crate) fn slot_lock_taken() {
        let under = under_bucket();
        TAKEN.with(|taken| {
            let mut now = taken.get();
            now.slot = now.slot.saturating_add(1);
            now.slot_under_bucket = now.slot_under_bucket.saturating_add(u32::from(under));
            taken.set(now);
        });
    }

    pub(crate) fn timer_lock_taken() {
        let under = under_bucket();
        TAKEN.with(|taken| {
            let mut now = taken.get();
            now.timer = now.timer.saturating_add(1);
            now.timer_under_bucket = now.timer_under_bucket.saturating_add(u32::from(under));
            taken.set(now);
        });
    }
}

#[cfg(not(all(any(test, feature = "host-test"), not(target_os = "none"))))]
mod probe {
    #[inline(always)]
    pub(crate) fn bucket_acquired() {}
    #[inline(always)]
    pub(crate) fn bucket_released() {}
    #[inline(always)]
    pub(crate) fn slot_lock_taken() {}
    #[inline(always)]
    pub(crate) fn timer_lock_taken() {}
}

#[cfg(all(any(test, feature = "host-test"), not(target_os = "none")))]
pub use probe::{begin, taken};
pub(crate) use probe::{bucket_acquired, bucket_released, slot_lock_taken, timer_lock_taken};
