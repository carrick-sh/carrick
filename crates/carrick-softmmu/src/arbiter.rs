//! The executor arbiter one soft carrier's seats share (#3368 E1 S2):
//! single-borrow ownership, FIFO run tickets and level-triggered hand-off
//! requests without `RawLock` debt.

use std::cell::{Cell, UnsafeCell};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::vec::Vec;

/// A run seat the arbiter can ask to hand its borrow on at its next block boundary.
pub trait HandoffSeat: Send + Sync {
    fn request_handoff(&self);
    fn withdraw_handoff(&self);
}

/// Lock-free single-borrow cell sharing `T` between host-side callers and
/// every `S` seat without `RawLock` debt. A borrower that must have the
/// borrow and meets another's borrow treats it as "not now": it asks the
/// recorded holder (the seat whose `run` holds the borrow, if one does) to
/// hand it on at its next block boundary, enrols on the release and probes
/// once ([`Self::borrow_when_released`], [`Self::borrow_for_run`]).
pub struct SeatArbiter<T, S: HandoffSeat> {
    borrowed: AtomicBool,
    inner: UnsafeCell<T>,
    /// Every borrow's release, the holder and the run queue are published
    /// under this lock.
    release: Mutex<SeatQueue<S>>,
    released: Condvar,
    /// The carrier's seats, the root's first: cross-seat notifications
    /// iterate this list.
    seats: Mutex<Vec<Arc<S>>>,
    /// How many host-side borrowers met another's borrow and waited for its
    /// release.
    contended: AtomicU64,
}

/// Who holds the borrow, and the order runs take it in.
struct SeatQueue<S> {
    /// The seat whose `run` holds the borrow. Only a run's borrow sets it
    /// ([`SeatArbiter::borrow_for_run`]) and only that borrow's release
    /// clears it, so at most one seat is ever recorded.
    holder: Option<Arc<S>>,
    /// FIFO tickets: a run takes the borrow only on its turn, so a run that
    /// handed the borrow on and re-enters queues behind the run it handed
    /// it to, and cannot retake it first.
    next_ticket: u64,
    serving: u64,
    /// Host-side borrowers enrolled on the release.
    host_waiters: u64,
}

impl<S> Default for SeatQueue<S> {
    fn default() -> Self {
        Self {
            holder: None,
            next_ticket: 0,
            serving: 0,
            host_waiters: 0,
        }
    }
}

impl<S> SeatQueue<S> {
    /// Whether anyone is enrolled for the borrow: a run behind the served
    /// ticket, or a host borrower. The hand-off is owed while this holds
    /// (the model's `handoff_due` is level-triggered on a waiting peer), so
    /// it is asked of whoever takes the borrow, not only of the holder a
    /// waiter met when it enrolled.
    const fn handoff_owed(&self) -> bool {
        self.next_ticket > self.serving || self.host_waiters > 0
    }
}

// SAFETY: `SeatArbiter` grants mutable/shared access to `T` only after winning
// an `Acquire` CAS on `borrowed` and releases with `Release`, refusing
// concurrent borrows instead of aliasing.
unsafe impl<T: Send, S: HandoffSeat> Send for SeatArbiter<T, S> {}
unsafe impl<T: Send, S: HandoffSeat> Sync for SeatArbiter<T, S> {}

std::thread_local! {
    /// Whether this thread holds a seat borrow: a second borrow on the
    /// same thread could only wait for itself.
    static HOLDS_SEAT_BORROW: Cell<bool> = const { Cell::new(false) };
}

/// Exclusive borrow guard granting mutable access to the value inside [`SeatArbiter`].
pub struct SeatBorrow<'a, T, S: HandoffSeat> {
    arbiter: &'a SeatArbiter<T, S>,
    /// A run's borrow: its release clears the recorded holder.
    run: bool,
}

impl<T, S: HandoffSeat> Drop for SeatBorrow<'_, T, S> {
    /// Release the borrow, then wake every borrower enrolled on it. The
    /// release goes through the release lock, so an enrolled borrower
    /// either probes this release or is already waiting for the notify.
    fn drop(&mut self) {
        let mut queue = self
            .arbiter
            .release
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if self.run {
            queue.holder = None;
        }
        self.arbiter.borrowed.store(false, Ordering::Release);
        drop(queue);
        HOLDS_SEAT_BORROW.with(|held| held.set(false));
        self.arbiter.released.notify_all();
    }
}

impl<T, S: HandoffSeat> core::ops::Deref for SeatBorrow<'_, T, S> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: `SeatBorrow` holds the exclusive `borrowed` token.
        unsafe { &*self.arbiter.inner.get() }
    }
}

impl<T, S: HandoffSeat> core::ops::DerefMut for SeatBorrow<'_, T, S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: `SeatBorrow` holds the exclusive `borrowed` token.
        unsafe { &mut *self.arbiter.inner.get() }
    }
}

impl<T, S: HandoffSeat> SeatArbiter<T, S> {
    /// Create a new arbiter owning `inner`.
    #[must_use]
    pub fn new(inner: T) -> Self {
        Self {
            borrowed: AtomicBool::new(false),
            inner: UnsafeCell::new(inner),
            release: Mutex::new(SeatQueue::default()),
            released: Condvar::new(),
            seats: Mutex::new(Vec::new()),
            contended: AtomicU64::new(0),
        }
    }

    /// Seat `seat` on this carrier, for cross-seat delivery between its seats.
    pub fn seat(&self, seat: &Arc<S>) {
        self.seats
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(Arc::clone(seat));
    }

    /// Lock and return the registered seats.
    pub fn seats(&self) -> MutexGuard<'_, Vec<Arc<S>>> {
        self.seats.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// How many host-side borrowers met another's borrow and waited for its
    /// release.
    #[must_use]
    pub fn contended(&self) -> u64 {
        self.contended.load(Ordering::Relaxed)
    }

    /// Probe once for a non-run borrow without blocking.
    #[must_use]
    pub fn try_borrow(&self) -> Option<SeatBorrow<'_, T, S>> {
        self.probe(false)
    }

    fn probe(&self, run: bool) -> Option<SeatBorrow<'_, T, S>> {
        self.borrowed
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| {
                HOLDS_SEAT_BORROW.with(|held| held.set(true));
                SeatBorrow { arbiter: self, run }
            })
    }

    /// A broken invariant, never contention: the thread already holds the
    /// borrow, so waiting for its release would wait for itself.
    fn assert_not_nested() {
        assert!(
            !HOLDS_SEAT_BORROW.with(Cell::get),
            "a nested seat borrow on one thread"
        );
    }

    /// Borrow for a host-side access, treating another's borrow as "not
    /// now": ask the recorded holder, if a run holds it, to hand it on at
    /// its next block boundary, enrol on its release, then probe once; each
    /// release wakes the borrower to probe again. Never an error.
    pub fn borrow_when_released(&self) -> SeatBorrow<'_, T, S> {
        Self::assert_not_nested();
        if let Some(guard) = self.probe(false) {
            return guard;
        }
        self.contended.fetch_add(1, Ordering::Relaxed);
        let mut queue = self.release.lock().unwrap_or_else(|p| p.into_inner());
        queue.host_waiters += 1;
        loop {
            if let Some(guard) = self.probe(false) {
                queue.host_waiters -= 1;
                return guard;
            }
            if let Some(holder) = &queue.holder {
                holder.request_handoff();
            }
            queue = self.released.wait(queue).unwrap_or_else(|p| p.into_inner());
        }
    }

    /// Borrow for `seat`'s run, in FIFO order among runs: take a ticket;
    /// until it is served and the borrow is free, ask the recorded holder to
    /// hand it on at its next block boundary, enrol on the release, then
    /// probe once. The run records `seat` as the holder, withdraws any
    /// hand-off request left over from its previous borrow, and asks itself
    /// for the hand-off if anyone is already enrolled.
    pub fn borrow_for_run(&self, seat: &Arc<S>) -> SeatBorrow<'_, T, S> {
        Self::assert_not_nested();
        let mut queue = self.release.lock().unwrap_or_else(|p| p.into_inner());
        let ticket = queue.next_ticket;
        queue.next_ticket += 1;
        loop {
            if queue.serving == ticket
                && let Some(guard) = self.probe(true)
            {
                queue.serving += 1;
                // A request left from this seat's previous borrow is stale;
                // one owed to a borrower already enrolled is asked now, as
                // that borrower may have enrolled while nobody held the
                // borrow and so asked nobody.
                seat.withdraw_handoff();
                if queue.handoff_owed() {
                    seat.request_handoff();
                }
                queue.holder = Some(Arc::clone(seat));
                return guard;
            }
            if let Some(holder) = &queue.holder {
                holder.request_handoff();
            }
            queue = self.released.wait(queue).unwrap_or_else(|p| p.into_inner());
        }
    }

    #[cfg(test)]
    fn tickets_issued(&self) -> u64 {
        self.release
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .next_ticket
    }

    #[cfg(test)]
    fn host_waiters(&self) -> u64 {
        self.release
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .host_waiters
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const WAIT_BOUND: Duration = Duration::from_secs(10);

    #[derive(Default)]
    struct TestSeat {
        asked: AtomicU64,
        withdrawn: AtomicU64,
    }

    impl HandoffSeat for TestSeat {
        fn request_handoff(&self) {
            self.asked.fetch_add(1, Ordering::AcqRel);
        }

        fn withdraw_handoff(&self) {
            self.withdrawn.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn poll_until(mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + WAIT_BOUND;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::yield_now();
        }
        cond()
    }

    #[test]
    fn a_host_borrower_asks_the_running_holder_and_then_borrows() {
        let arbiter = SeatArbiter::new(());
        let seat = Arc::new(TestSeat::default());

        std::thread::scope(|scope| {
            let (ready_tx, ready_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let arbiter_ref = &arbiter;
            let seat_ref = &seat;
            let r = scope.spawn(move || {
                let guard = arbiter_ref.borrow_for_run(seat_ref);
                let _ = ready_tx.send(());
                let saw_ask = poll_until(|| seat_ref.asked.load(Ordering::Acquire) > 0);
                drop(guard);
                let _ = done_tx.send(saw_ask);
            });

            if let Err(err) = ready_rx.recv_timeout(WAIT_BOUND) {
                panic!("run thread never acquired the borrow ({err})");
            }

            let host_guard = arbiter.borrow_when_released();
            drop(host_guard);

            match done_rx.recv_timeout(WAIT_BOUND) {
                Ok(true) => {}
                Ok(false) => panic!("running holder never saw request_handoff"),
                Err(err) => panic!("run thread never finished ({err})"),
            }
            r.join().unwrap();
        });

        assert!(seat.asked.load(Ordering::Acquire) >= 1);
        assert_eq!(arbiter.contended(), 1);
    }

    #[test]
    fn a_run_that_takes_the_borrow_while_a_host_waits_asks_itself() {
        for _attempt in 0..16 {
            let arbiter = SeatArbiter::new(());
            let seat = Arc::new(TestSeat::default());

            let h_done = AtomicBool::new(false);
            let mut main_guard = Some(arbiter.try_borrow().expect("initial try_borrow"));

            let (asked, host_went_first) = std::thread::scope(|scope| {
                let arbiter_ref = &arbiter;
                let seat_ref = &seat;
                let h_done_ref = &h_done;

                let (r_done_tx, r_done_rx) = mpsc::channel();
                let r = scope.spawn(move || {
                    let guard = arbiter_ref.borrow_for_run(seat_ref);
                    let saw_ask = poll_until(|| {
                        seat_ref.asked.load(Ordering::Acquire) > 0
                            || h_done_ref.load(Ordering::Acquire)
                    });
                    let asked = seat_ref.asked.load(Ordering::Acquire);
                    let host_first = h_done_ref.load(Ordering::Acquire);
                    drop(guard);
                    let _ = r_done_tx.send((saw_ask, asked, host_first));
                });

                if !poll_until(|| arbiter.tickets_issued() == 1) {
                    drop(main_guard.take());
                    panic!("run borrower never took its ticket");
                }

                let (h_done_tx, h_done_rx) = mpsc::channel();
                let h = scope.spawn(move || {
                    let guard = arbiter_ref.borrow_when_released();
                    drop(guard);
                    h_done_ref.store(true, Ordering::Release);
                    let _ = h_done_tx.send(());
                });

                if !poll_until(|| arbiter.contended() == 1 && arbiter.host_waiters() == 1) {
                    drop(main_guard.take());
                    panic!("host borrower never enrolled");
                }

                drop(main_guard.take());

                let (saw_ask, asked, host_first) = match r_done_rx.recv_timeout(WAIT_BOUND) {
                    Ok(res) => res,
                    Err(err) => panic!("run thread never finished ({err})"),
                };
                if let Err(err) = h_done_rx.recv_timeout(WAIT_BOUND) {
                    panic!("host borrower never finished ({err})");
                }
                h.join().unwrap();
                r.join().unwrap();
                assert!(saw_ask, "run never saw asked > 0 while holding");
                (asked, host_first)
            });

            if !host_went_first {
                assert!(asked >= 1);
                return;
            }
        }
        panic!("host borrower always beat run borrower across 16 attempts");
    }

    #[test]
    fn runs_take_the_borrow_in_ticket_order() {
        let arbiter = SeatArbiter::new(());
        let seat_a = Arc::new(TestSeat::default());
        let seat_b = Arc::new(TestSeat::default());
        let order: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

        let mut main_guard = Some(arbiter.try_borrow().expect("initial try_borrow"));

        std::thread::scope(|scope| {
            let (a_tx, a_rx) = mpsc::channel();
            let (b_tx, b_rx) = mpsc::channel();
            let arbiter_ref = &arbiter;
            let seat_a_ref = &seat_a;
            let seat_b_ref = &seat_b;
            let order_ref = &order;

            let a = scope.spawn(move || {
                let guard = arbiter_ref.borrow_for_run(seat_a_ref);
                order_ref.lock().unwrap().push("a");
                drop(guard);
                let _ = a_tx.send(());
            });
            if !poll_until(|| arbiter.tickets_issued() == 1) {
                drop(main_guard.take());
                panic!("run A never took ticket 0");
            }

            let b = scope.spawn(move || {
                let guard = arbiter_ref.borrow_for_run(seat_b_ref);
                order_ref.lock().unwrap().push("b");
                drop(guard);
                let _ = b_tx.send(());
            });
            if !poll_until(|| arbiter.tickets_issued() == 2) {
                drop(main_guard.take());
                panic!("run B never took ticket 1");
            }

            drop(main_guard.take());

            if let Err(err) = a_rx.recv_timeout(WAIT_BOUND) {
                panic!("run A never finished ({err})");
            }
            if let Err(err) = b_rx.recv_timeout(WAIT_BOUND) {
                panic!("run B never finished ({err})");
            }
            a.join().unwrap();
            b.join().unwrap();
        });

        assert_eq!(*order.lock().unwrap(), ["a", "b"]);
    }
}
