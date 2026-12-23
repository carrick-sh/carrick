//! The executor arbiter one soft carrier's seats share (#3368 E1 S2):
//! single-borrow ownership, FIFO run tickets and level-triggered hand-off
//! requests without `RawLock` debt.

use core::marker::PhantomData;
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::vec::Vec;

use crate::retirement::current_thread_token;

/// A run seat the arbiter can ask to hand its borrow on at its next block boundary.
pub trait HandoffSeat: Send + Sync {
    fn request_handoff(&self);
    fn withdraw_handoff(&self);
}

/// Single-borrow cell sharing `T` between host-side callers and every `S`
/// seat without `RawLock` debt: the borrow itself is one atomic flag, and
/// the FIFO of waiting borrowers lives in a leaf lock beside it. A borrower that must have the
/// borrow and meets another's borrow treats it as "not now": it asks the
/// recorded holder (the seat whose `run` holds the borrow, if one does) to
/// hand it on at its next block boundary, enrols on the release and probes
/// once ([`Self::borrow_when_released`], [`Self::borrow_for_run`]).
pub struct SeatArbiter<T, S: HandoffSeat> {
    borrowed: AtomicBool,
    /// The thread holding the borrow ([`current_thread_token`]), or 0: the
    /// nesting check is this arbiter's, so a thread may hold two carriers'
    /// borrows at once (#3392).
    holder_thread: AtomicUsize,
    inner: UnsafeCell<T>,
    /// Every borrow's release, the holder and the run queue are published
    /// under this lock.
    release: Mutex<SeatQueue<S>>,
    released: Condvar,
    /// The carrier's seats, the root's first: cross-seat notifications
    /// iterate this list.
    seats: Mutex<Vec<Arc<S>>>,
    /// How many host-side borrowers took a ticket and waited for their turn
    /// (another's borrow, or a queued borrower ahead of them).
    contended: AtomicU64,
}

/// Who holds the borrow, and the order borrowers take it in.
struct SeatQueue<S> {
    /// The seat whose `run` holds the borrow. Only a run's borrow sets it
    /// ([`SeatArbiter::borrow_for_run`]) and only that borrow's release
    /// clears it, so at most one seat is ever recorded.
    holder: Option<Arc<S>>,
    /// FIFO tickets, one queue for runs and host borrowers (the model's
    /// `order`, #3392): every borrower that must wait takes the borrow only
    /// on its turn, so a run that handed the borrow on and re-enters queues
    /// behind whoever it handed it to, run or host, and cannot retake it
    /// first.
    next_ticket: u64,
    serving: u64,
}

impl<S> Default for SeatQueue<S> {
    fn default() -> Self {
        Self {
            holder: None,
            next_ticket: 0,
            serving: 0,
        }
    }
}

impl<S> SeatQueue<S> {
    /// Whether anyone is enrolled for the borrow: a ticket behind the served
    /// one, a run's or a host borrower's. The hand-off is owed while this holds
    /// (the model's `handoff_due` is level-triggered on a waiting peer), so
    /// it is asked of whoever takes the borrow, not only of the holder a
    /// waiter met when it enrolled.
    const fn handoff_owed(&self) -> bool {
        self.next_ticket > self.serving
    }
}

// SAFETY: `SeatArbiter` grants mutable/shared access to `T` only after winning
// an `Acquire` CAS on `borrowed` and releases with `Release`, refusing
// concurrent borrows instead of aliasing.
unsafe impl<T: Send, S: HandoffSeat> Send for SeatArbiter<T, S> {}
unsafe impl<T: Send, S: HandoffSeat> Sync for SeatArbiter<T, S> {}

/// Exclusive borrow guard granting mutable access to the value inside [`SeatArbiter`].
pub struct SeatBorrow<'a, T, S: HandoffSeat> {
    arbiter: &'a SeatArbiter<T, S>,
    /// A run's borrow: its release clears the recorded holder.
    run: bool,
    /// Never `Send`: the borrow is released on the thread that took it, so
    /// `holder_thread` names that thread for the borrow's whole life.
    _thread: PhantomData<*const ()>,
}

/// `SeatBorrow` is not `Send`: this resolves only while no `Send` impl
/// exists (two candidate impls of `NotSend<_>` would make it ambiguous).
const _: fn() = || {
    trait NotSend<A> {
        fn check() {}
    }
    impl<T: ?Sized> NotSend<()> for T {}
    impl<T: ?Sized + Send> NotSend<u8> for T {}
    struct Seat;
    impl HandoffSeat for Seat {
        fn request_handoff(&self) {}
        fn withdraw_handoff(&self) {}
    }
    <SeatBorrow<'static, (), Seat> as NotSend<_>>::check();
};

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
        self.arbiter.holder_thread.store(0, Ordering::Relaxed);
        self.arbiter.borrowed.store(false, Ordering::Release);
        drop(queue);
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
            holder_thread: AtomicUsize::new(0),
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

    /// Remove a retired execution seat so dropped vCPUs do not leak seats.
    pub fn unseat(&self, seat: &Arc<S>) {
        self.seats
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|existing| !Arc::ptr_eq(existing, seat));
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
    #[cfg(test)]
    pub fn try_borrow(&self) -> Option<SeatBorrow<'_, T, S>> {
        self.probe(false)
    }

    fn probe(&self, run: bool) -> Option<SeatBorrow<'_, T, S>> {
        self.borrowed
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| {
                self.holder_thread
                    .store(current_thread_token(), Ordering::Relaxed);
                SeatBorrow {
                    arbiter: self,
                    run,
                    _thread: PhantomData,
                }
            })
    }

    /// A broken invariant, never contention: the thread already holds this
    /// arbiter's borrow, so waiting for its release would wait for itself.
    /// Only this thread stores its own token, so a peer's borrow never
    /// reads as this thread's.
    fn assert_not_nested(&self) {
        assert!(
            self.holder_thread.load(Ordering::Relaxed) != current_thread_token(),
            "a nested seat borrow on one thread"
        );
    }

    /// Borrow for a host-side access, treating another's borrow as "not
    /// now". With nobody queued it probes once; otherwise it takes a ticket
    /// in the runs' FIFO (a free borrow ahead of a served ticket is that
    /// ticket's), and until its turn comes and the borrow is free it asks the
    /// recorded holder, if a run holds it, to hand it on at its next block
    /// boundary, enrols on the release, then probes once. Never an error.
    pub fn borrow_when_released(&self) -> SeatBorrow<'_, T, S> {
        self.assert_not_nested();
        let mut queue = self.release.lock().unwrap_or_else(|p| p.into_inner());
        if !queue.handoff_owed()
            && let Some(guard) = self.probe(false)
        {
            return guard;
        }
        self.contended.fetch_add(1, Ordering::Relaxed);
        let ticket = queue.next_ticket;
        queue.next_ticket += 1;
        loop {
            if queue.serving == ticket
                && let Some(guard) = self.probe(false)
            {
                queue.serving += 1;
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
        self.assert_not_nested();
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

    /// The level-triggered hand-off (#3391's P0, the model's `handoff_due`):
    /// run A takes the borrow while run B is already queued behind it, and
    /// B enrolled while nobody held the borrow, so B asked nobody. Taking
    /// the borrow must ask A itself. B's ticket is not served until A's
    /// borrow is released, so A is always the one that takes it. Not M10's
    /// witness: B's wake from the release may also ask A once A holds, so
    /// a missing self-request can pass here; W8 (`soft_seats`) kills M10.
    #[test]
    fn a_run_that_takes_the_borrow_while_another_waits_asks_itself() {
        let arbiter = SeatArbiter::new(());
        let seat_a = Arc::new(TestSeat::default());
        let seat_b = Arc::new(TestSeat::default());
        let mut main_guard = Some(arbiter.try_borrow().expect("initial try_borrow"));

        let (a_saw_ask, b_was_asked) = std::thread::scope(|scope| {
            let arbiter_ref = &arbiter;
            let (seat_a_ref, seat_b_ref) = (&seat_a, &seat_b);
            let (a_tx, a_rx) = mpsc::channel();
            let (b_tx, b_rx) = mpsc::channel();
            let a = scope.spawn(move || {
                let guard = arbiter_ref.borrow_for_run(seat_a_ref);
                let saw = poll_until(|| seat_a_ref.asked.load(Ordering::Acquire) > 0);
                drop(guard);
                let _ = a_tx.send(saw);
            });
            if !poll_until(|| arbiter.tickets_issued() == 1) {
                drop(main_guard.take());
                panic!("run A never took ticket 0");
            }
            let b = scope.spawn(move || {
                let guard = arbiter_ref.borrow_for_run(seat_b_ref);
                drop(guard);
                let _ = b_tx.send(());
            });
            if !poll_until(|| arbiter.tickets_issued() == 2) {
                drop(main_guard.take());
                panic!("run B never took ticket 1");
            }
            // Neither run has held the borrow, so no holder was recorded and
            // neither enrolment asked anyone.
            let b_was_asked = seat_b.asked.load(Ordering::Acquire);
            assert_eq!(
                seat_a.asked.load(Ordering::Acquire),
                0,
                "A asked before it held"
            );
            drop(main_guard.take());
            let a_saw_ask = match a_rx.recv_timeout(WAIT_BOUND) {
                Ok(saw) => saw,
                Err(err) => panic!("run A never finished ({err})"),
            };
            if let Err(err) = b_rx.recv_timeout(WAIT_BOUND) {
                panic!("run B never took the borrow after A's release ({err})");
            }
            a.join().unwrap();
            b.join().unwrap();
            (a_saw_ask, b_was_asked)
        });

        assert!(
            a_saw_ask,
            "run A took the borrow with run B queued and was never asked for the hand-off"
        );
        assert_eq!(b_was_asked, 0);
        assert_eq!(
            seat_a.withdrawn.load(Ordering::Acquire),
            1,
            "A withdrew once, on taking"
        );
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

    /// #3392 P1 (host tickets): a host waiter's turn is reserved. A run that
    /// releases the borrow and at once asks for it again, as an in-run
    /// hand-off does, queues behind the host borrower already waiting; it
    /// never retakes the borrow first. Each round is deterministic with
    /// tickets; without them the run wins the release race almost always,
    /// and every one of 64 rounds must hold.
    #[test]
    fn a_run_that_hands_off_and_retakes_queues_behind_a_waiting_host() {
        const ROUNDS: u64 = 64;
        let arbiter = SeatArbiter::new(());
        let seat = Arc::new(TestSeat::default());
        let taken = AtomicU64::new(0);
        let mut held = Some(arbiter.borrow_for_run(&seat));
        let barged = std::thread::scope(|scope| {
            let (arbiter_ref, taken_ref) = (&arbiter, &taken);
            // One borrow per round, each asked for while the run holds the
            // borrow, so the host never takes a free borrow by its fast path.
            let (go, rounds) = mpsc::channel::<()>();
            let host = scope.spawn(move || {
                while rounds.recv().is_ok() {
                    let guard = arbiter_ref.borrow_when_released();
                    taken_ref.fetch_add(1, Ordering::AcqRel);
                    drop(guard);
                }
            });
            let mut barged = None;
            for round in 0..ROUNDS {
                go.send(()).unwrap();
                if !poll_until(|| arbiter.contended() == round + 1) {
                    drop(held.take());
                    panic!("the host borrower never enrolled in round {round}");
                }
                drop(held.take());
                held = Some(arbiter.borrow_for_run(&seat));
                if taken.load(Ordering::Acquire) != round + 1 {
                    barged = Some(round);
                    break;
                }
            }
            drop(held.take());
            drop(go);
            host.join().unwrap();
            barged
        });
        assert_eq!(
            barged, None,
            "the re-entering run took the borrow ahead of the waiting host borrower"
        );
    }

    /// #3392 P1 (host fast path): a host borrow that finds the borrow free
    /// while a run is queued for it takes a ticket behind that run instead
    /// of barging (the fast path probes only while nobody is queued).
    #[test]
    fn a_host_fast_path_never_takes_a_borrow_a_queued_run_is_owed() {
        const ROUNDS: usize = 32;
        let arbiter = SeatArbiter::new(());
        let seat = Arc::new(TestSeat::default());
        for round in 0..ROUNDS {
            let order: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
            let mut held = Some(arbiter.try_borrow().expect("a free borrow"));
            let tickets = arbiter.tickets_issued();
            std::thread::scope(|scope| {
                let (arbiter_ref, seat_ref, order_ref) = (&arbiter, &seat, &order);
                let run = scope.spawn(move || {
                    let guard = arbiter_ref.borrow_for_run(seat_ref);
                    order_ref.lock().unwrap().push("run");
                    drop(guard);
                });
                if !poll_until(|| arbiter.tickets_issued() == tickets + 1) {
                    drop(held.take());
                    panic!("the run never took its ticket in round {round}");
                }
                drop(held.take());
                let guard = arbiter.borrow_when_released();
                order.lock().unwrap().push("host");
                drop(guard);
                run.join().unwrap();
            });
            assert_eq!(
                *order.lock().unwrap(),
                ["run", "host"],
                "round {round}: the host's fast path took the borrow the queued run was owed"
            );
        }
    }

    /// #3392: the nesting check is per arbiter. A thread that holds one
    /// carrier's borrow may borrow another carrier's: only a second borrow
    /// of the same arbiter could wait for itself.
    #[test]
    fn one_thread_may_hold_two_arbiters_borrows() {
        let first: SeatArbiter<u8, TestSeat> = SeatArbiter::new(1);
        let second: SeatArbiter<u8, TestSeat> = SeatArbiter::new(2);
        let held = first.borrow_when_released();
        let other = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            *second.borrow_when_released()
        }));
        drop(held);
        assert_eq!(
            other.ok(),
            Some(2),
            "borrowing a second arbiter while holding the first is refused as nesting"
        );
    }

    /// Releasing one arbiter's borrow must not forget that the thread still
    /// holds another's: a later re-borrow of the held one is the broken
    /// invariant, never a wait for itself.
    #[test]
    fn a_held_borrow_stays_nested_after_another_arbiters_release() {
        let first: SeatArbiter<u8, TestSeat> = SeatArbiter::new(1);
        let second: SeatArbiter<u8, TestSeat> = SeatArbiter::new(2);
        let held = first.borrow_when_released();
        let other = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(second.borrow_when_released());
        }));
        // A regression waits here for this thread's own `held`, which
        // nothing can release (the borrow is not `Send`): end the test
        // binary loudly at the bound instead of hanging it.
        let (done, watched) = mpsc::channel::<()>();
        let watchdog = std::thread::spawn(move || {
            if watched.recv_timeout(WAIT_BOUND) == Err(mpsc::RecvTimeoutError::Timeout) {
                // Straight to the stderr handle: the harness captures
                // `eprintln!`, and an abort never prints what it captured.
                let _ = std::io::Write::write_all(
                    &mut std::io::stderr(),
                    b"re-borrowing the held arbiter waited for itself\n",
                );
                std::process::abort();
            }
        });
        let nested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(first.borrow_when_released());
        }));
        let _ = done.send(());
        watchdog.join().unwrap();
        drop(held);
        assert!(other.is_ok(), "the second arbiter's borrow is not nesting");
        let message = nested
            .err()
            .and_then(|panic| panic.downcast_ref::<&'static str>().copied());
        assert_eq!(
            message,
            Some("a nested seat borrow on one thread"),
            "re-borrowing the held arbiter is the nesting invariant"
        );
    }
}
