//! The one interruptible timer owner of a carrier.
//!
//! Every armed guest timer of a carrier (POSIX `timer_settime`, the HVPatch
//! per-process `setitimer` slots) is a [`TimerDriver`] enrolled here under a
//! [`TimerKey`]. ONE host thread per owner parks on a condition variable until
//! the earliest due point, runs that driver's next step, and re-enrols it at
//! the instant the step returns. Nothing sleeps in `std::thread::sleep`:
//!
//! - a re-arm ([`TimerOwner::schedule`] on a live key) replaces the driver,
//! - `timer_delete` / a disarm ([`TimerOwner::cancel`]) removes it and WAKES
//!   the thread,
//! - the thread exits as soon as no driver is enrolled, and the call that
//!   removed the last one JOINS it before returning, so "no armed timer"
//!   means "no timer thread",
//! - [`TimerOwner::shutdown`] (also `Drop`) removes every driver and joins.
//!
//! The owner decides only WHEN a driver runs. Whether an expiry is still the
//! live arm's is the driver's own gated decision (a POSIX slot's
//! `TransitionGate` + generation, an itimer table's slot gate), exactly as it
//! was for the per-timer threads this replaces.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{JoinHandle, ThreadId};
use std::time::Instant;

/// What a [`TimerDriver`] step asks of the owner next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerStep {
    /// Run the driver again at this instant.
    At(Instant),
    /// The arm is finished (one-shot delivered, superseded, deleted, or its
    /// process is gone): drop the driver.
    Retired,
}

/// One armed timer's expiry state machine. Each call performs one step (a
/// gated expiry decision and, when due, its delivery) and says when to run
/// next. It runs on the owner thread with no owner lock held; it must stay
/// bounded and must not call back into the same [`TimerOwner`].
pub type TimerDriver = Box<dyn FnMut() -> TimerStep + Send>;

/// Names one armed timer inside one [`TimerOwner`]: a scope (the POSIX table,
/// or one process's interval timers) and a slot within it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TimerKey {
    scope: u64,
    slot: u64,
}

impl TimerKey {
    /// The key of `slot` in `scope`. A scope comes from
    /// [`TimerOwner::allocate_scope`].
    pub const fn new(scope: TimerScope, slot: u64) -> Self {
        Self {
            scope: scope.0,
            slot,
        }
    }
}

/// A key namespace inside one [`TimerOwner`], minted by
/// [`TimerOwner::allocate_scope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TimerScope(u64);

struct Entry {
    /// Distinguishes this enrolment from a replacement under the same key
    /// made while the owner thread was running this one's step.
    token: u64,
    due: Instant,
    /// `None` while the owner thread runs the step.
    driver: Option<TimerDriver>,
}

#[derive(Default)]
struct State {
    entries: HashMap<TimerKey, Entry>,
    next_token: u64,
    next_scope: u64,
    /// An owner thread exists and has not yet decided to exit. Cleared by the
    /// thread itself, under the lock, as its last locked action.
    running: bool,
    thread: Option<JoinHandle<()>>,
    thread_id: Option<ThreadId>,
    shutdown: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The per-carrier timer owner. See the module docs.
#[derive(Default)]
pub struct TimerOwner {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for TimerOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.shared.lock();
        f.debug_struct("TimerOwner")
            .field("armed", &state.entries.len())
            .field("running", &state.running)
            .finish()
    }
}

/// What [`TimerOwner::census`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerOwnerCensus {
    /// Drivers enrolled (armed guest timers).
    pub armed: usize,
    /// Whether the owner currently has a live host thread.
    pub thread_live: bool,
    /// Whether the owner was shut down: it refuses every later arm.
    pub shut_down: bool,
}

/// Host thread name of every owner thread (fits Linux's 15-byte `comm`).
pub const TIMER_OWNER_THREAD_NAME: &str = "carrick-timers";

impl TimerOwner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a key namespace no other caller of this owner shares.
    pub fn allocate_scope(&self) -> TimerScope {
        let mut state = self.shared.lock();
        state.next_scope += 1;
        TimerScope(state.next_scope)
    }

    /// Enrol `driver` under `key`, first run at `first_due`, replacing any
    /// driver already enrolled there. Returns `false` (dropping the driver)
    /// once the owner is shut down or when no host thread can be started.
    pub fn schedule(&self, key: TimerKey, first_due: Instant, driver: TimerDriver) -> bool {
        let mut state = self.shared.lock();
        if state.shutdown {
            return false;
        }
        if !state.running {
            // The previous thread (if any) cleared `running` as its last
            // locked action, so this join only waits out its return.
            if let Some(retired) = state.thread.take() {
                let _ = retired.join();
            }
            let shared = Arc::clone(&self.shared);
            let Ok(handle) = std::thread::Builder::new()
                .name(TIMER_OWNER_THREAD_NAME.to_owned())
                .spawn(move || run_owner(&shared))
            else {
                return false;
            };
            state.thread_id = Some(handle.thread().id());
            state.thread = Some(handle);
            state.running = true;
        }
        state.next_token += 1;
        let token = state.next_token;
        state.entries.insert(
            key,
            Entry {
                token,
                due: first_due,
                driver: Some(driver),
            },
        );
        self.shared.changed.notify_all();
        true
    }

    /// Remove the driver under `key`, wake the owner thread, and, when that
    /// was the last driver, join the thread before returning.
    pub fn cancel(&self, key: TimerKey) {
        let mut state = self.shared.lock();
        state.entries.remove(&key);
        self.shared.changed.notify_all();
        self.reap_if_idle(state);
    }

    /// [`Self::cancel`] every driver of `scope`.
    pub fn cancel_scope(&self, scope: TimerScope) {
        let mut state = self.shared.lock();
        state.entries.retain(|key, _| key.scope != scope.0);
        self.shared.changed.notify_all();
        self.reap_if_idle(state);
    }

    /// Remove every driver, refuse new ones, and join the owner thread.
    pub fn shutdown(&self) {
        let mut state = self.shared.lock();
        state.shutdown = true;
        state.entries.clear();
        self.shared.changed.notify_all();
        self.reap_if_idle(state);
    }

    /// A read-only snapshot of this owner, for diagnostics and witnesses.
    pub fn census(&self) -> TimerOwnerCensus {
        let state = self.shared.lock();
        TimerOwnerCensus {
            armed: state.entries.len(),
            thread_live: state.running || state.thread.as_ref().is_some_and(|t| !t.is_finished()),
            shut_down: state.shutdown,
        }
    }

    /// How many drivers are enrolled.
    pub fn armed(&self) -> usize {
        self.shared.lock().entries.len()
    }

    /// Whether this owner currently has a live host thread.
    pub fn has_live_thread(&self) -> bool {
        let state = self.shared.lock();
        state.running || state.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// With no driver enrolled, wait for the owner thread to commit to its
    /// exit and join it. A concurrent `schedule` keeps the thread alive, in
    /// which case there is nothing to reap. A driver step that reaches here
    /// (it dropped the last reference to its own carrier) cannot join itself;
    /// the thread exits on its own right after that step.
    fn reap_if_idle(&self, state: MutexGuard<'_, State>) {
        if state.thread_id == Some(std::thread::current().id()) {
            return;
        }
        let mut state = self
            .shared
            .changed
            .wait_while(state, |state| state.running && state.entries.is_empty())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.running {
            return;
        }
        let retired = state.thread.take();
        drop(state);
        if let Some(retired) = retired {
            let _ = retired.join();
        }
    }
}

impl Drop for TimerOwner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_owner(shared: &Shared) {
    let mut state = shared.lock();
    loop {
        let next = state
            .entries
            .iter()
            .filter(|(_, entry)| entry.driver.is_some())
            .min_by_key(|(_, entry)| entry.due)
            .map(|(key, entry)| (*key, entry.due, entry.token));
        let Some((key, due, token)) = next else {
            if state.entries.is_empty() {
                // Last locked action: a `schedule` after this starts a fresh
                // thread; a canceller waiting in `reap_if_idle` joins this one.
                state.running = false;
                shared.changed.notify_all();
                return;
            }
            // Unreachable in practice (only this thread takes a driver out),
            // but parking is the safe answer to "nothing runnable".
            state = shared
                .changed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            continue;
        };
        let now = Instant::now();
        if due > now {
            state = shared
                .changed
                .wait_timeout(state, due - now)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
            continue;
        }
        let Some(mut driver) = state
            .entries
            .get_mut(&key)
            .and_then(|entry| entry.driver.take())
        else {
            continue;
        };
        drop(state);
        let step = driver();
        state = shared.lock();
        // Still this enrolment (not cancelled or replaced while the step
        // ran) and it wants another run: re-enrol it. Otherwise drop the
        // driver, outside the lock: it may own the last reference to
        // anything.
        let current = state
            .entries
            .get(&key)
            .is_some_and(|entry| entry.token == token);
        match (current, step) {
            (true, TimerStep::At(due)) => {
                if let Some(entry) = state.entries.get_mut(&key) {
                    entry.due = due;
                    entry.driver = Some(driver);
                }
            }
            (current, _) => {
                if current {
                    state.entries.remove(&key);
                }
                drop(state);
                drop(driver);
                state = shared.lock();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    const FAR: Duration = Duration::from_secs(3600);
    const BOUND: Duration = Duration::from_secs(10);

    #[test]
    fn cancel_of_the_last_driver_joins_the_owner_thread() {
        let owner = TimerOwner::new();
        let scope = owner.allocate_scope();
        assert!(!owner.has_live_thread());
        assert!(owner.schedule(
            TimerKey::new(scope, 1),
            Instant::now() + FAR,
            Box::new(|| TimerStep::Retired),
        ));
        assert!(owner.schedule(
            TimerKey::new(scope, 2),
            Instant::now() + FAR,
            Box::new(|| TimerStep::Retired),
        ));
        assert!(owner.has_live_thread());
        owner.cancel(TimerKey::new(scope, 1));
        assert!(owner.has_live_thread(), "one driver is still enrolled");
        owner.cancel(TimerKey::new(scope, 2));
        assert!(!owner.has_live_thread());
        assert_eq!(owner.armed(), 0);
    }

    #[test]
    fn a_retired_driver_leaves_no_thread_and_a_new_arm_starts_one() {
        let owner = TimerOwner::new();
        let scope = owner.allocate_scope();
        let (fired_tx, fired_rx) = mpsc::channel();
        assert!(owner.schedule(
            TimerKey::new(scope, 7),
            Instant::now(),
            Box::new(move || {
                let _ = fired_tx.send(());
                TimerStep::Retired
            }),
        ));
        fired_rx.recv_timeout(BOUND).expect("driver runs when due");
        // The next enrolment joins the retired thread and starts a fresh one.
        let (again_tx, again_rx) = mpsc::channel();
        assert!(owner.schedule(
            TimerKey::new(scope, 7),
            Instant::now(),
            Box::new(move || {
                let _ = again_tx.send(());
                TimerStep::Retired
            }),
        ));
        again_rx.recv_timeout(BOUND).expect("second driver runs");
        owner.shutdown();
        assert!(!owner.has_live_thread());
    }

    #[test]
    fn scopes_cancel_apart_on_one_owner() {
        let owner = TimerOwner::new();
        let a = owner.allocate_scope();
        let b = owner.allocate_scope();
        assert_ne!(a, b);
        let (order_tx, order_rx) = mpsc::channel();
        let now = Instant::now();
        // Scope a's drivers are never due on their own: only the cancel
        // decides that they do not run, whatever the host load.
        for (scope, slot, after) in [
            (a, 1_u64, FAR),
            (b, 1, Duration::from_millis(10)),
            (a, 2, FAR),
        ] {
            let order_tx = order_tx.clone();
            assert!(owner.schedule(
                TimerKey::new(scope, slot),
                now + after,
                Box::new(move || {
                    let _ = order_tx.send((scope, slot, std::thread::current().id()));
                    TimerStep::Retired
                }),
            ));
        }
        // Same slot number in the other scope is a different timer.
        owner.cancel_scope(a);
        assert_eq!(owner.armed(), 1, "only scope b's driver stays enrolled");
        let (scope, slot, _thread) = order_rx.recv_timeout(BOUND).expect("scope b fires");
        assert_eq!((scope, slot), (b, 1));
        owner.shutdown();
        assert!(
            order_rx.try_recv().is_err(),
            "a cancelled scope's drivers must not run"
        );
    }

    #[test]
    fn a_rearm_under_one_key_replaces_the_pending_driver() {
        let owner = TimerOwner::new();
        let scope = owner.allocate_scope();
        let key = TimerKey::new(scope, 3);
        let stale = Arc::new(AtomicU32::new(0));
        let stale_runs = Arc::clone(&stale);
        assert!(owner.schedule(
            key,
            Instant::now() + FAR,
            Box::new(move || {
                stale_runs.fetch_add(1, Ordering::SeqCst);
                TimerStep::Retired
            }),
        ));
        let (fired_tx, fired_rx) = mpsc::channel();
        let mut steps = 0_u32;
        assert!(owner.schedule(
            key,
            Instant::now(),
            Box::new(move || {
                steps += 1;
                let _ = fired_tx.send(steps);
                if steps < 3 {
                    TimerStep::At(Instant::now())
                } else {
                    TimerStep::Retired
                }
            }),
        ));
        for expected in 1..=3 {
            assert_eq!(fired_rx.recv_timeout(BOUND), Ok(expected));
        }
        // The third step reported from INSIDE the step; the join is what
        // orders this thread after its retirement.
        owner.shutdown();
        assert_eq!(owner.armed(), 0);
        assert_eq!(stale.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_step_that_was_replaced_while_it_ran_is_not_reenrolled_over_the_replacement() {
        let owner = TimerOwner::new();
        let scope = owner.allocate_scope();
        let key = TimerKey::new(scope, 5);
        let (parked_tx, parked_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel::<()>();
        let stale_steps = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&stale_steps);
        assert!(owner.schedule(
            key,
            Instant::now(),
            Box::new(move || {
                if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                    let _ = parked_tx.send(());
                    let _ = resume_rx.recv_timeout(BOUND);
                }
                // Asks for an immediate re-run: due before the probe below.
                TimerStep::At(Instant::now())
            }),
        ));
        parked_rx.recv_timeout(BOUND).expect("driver is mid-step");
        // A re-arm under the same key while the old arm's step is running.
        let replacement_steps = Arc::new(AtomicU32::new(0));
        let replaced = Arc::clone(&replacement_steps);
        assert!(owner.schedule(
            key,
            Instant::now() + FAR,
            Box::new(move || {
                replaced.fetch_add(1, Ordering::SeqCst);
                TimerStep::Retired
            }),
        ));
        resume_tx.send(()).expect("driver is parked");
        // The owner runs drivers in due order on one thread: were the stale
        // step re-enrolled (due immediately), it would run again before this
        // probe, which is enrolled after the stale step was released.
        let (probe_tx, probe_rx) = mpsc::channel();
        assert!(owner.schedule(
            TimerKey::new(scope, 6),
            Instant::now() + Duration::from_millis(20),
            Box::new(move || {
                let _ = probe_tx.send(());
                TimerStep::Retired
            }),
        ));
        probe_rx.recv_timeout(BOUND).expect("probe runs");
        // The probe reported from inside its step; take its entry off so the
        // census below counts the replacement alone.
        owner.cancel(TimerKey::new(scope, 6));
        assert_eq!(
            stale_steps.load(Ordering::SeqCst),
            1,
            "a replaced arm's step must not be re-enrolled"
        );
        assert_eq!(owner.armed(), 1, "the replacement stays enrolled");
        owner.shutdown();
        assert_eq!(replacement_steps.load(Ordering::SeqCst), 0);
        assert!(!owner.has_live_thread());
    }

    #[test]
    fn shutdown_refuses_later_arms_and_cancel_mid_step_does_not_reenrol() {
        let owner = TimerOwner::new();
        let scope = owner.allocate_scope();
        let key = TimerKey::new(scope, 9);
        let (parked_tx, parked_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel::<()>();
        let steps = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&steps);
        assert!(owner.schedule(
            key,
            Instant::now(),
            Box::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = parked_tx.send(());
                let _ = resume_rx.recv_timeout(BOUND);
                TimerStep::At(Instant::now())
            }),
        ));
        parked_rx.recv_timeout(BOUND).expect("driver is mid-step");
        // Cancel while the step runs: it must not be re-enrolled when the
        // step returns `At`.
        let canceller = {
            let shared = Arc::clone(&owner.shared);
            std::thread::spawn(move || {
                let mut state = shared.lock();
                state.entries.remove(&key);
                shared.changed.notify_all();
            })
        };
        canceller.join().expect("cancel");
        resume_tx.send(()).expect("driver is parked");
        owner.shutdown();
        assert_eq!(steps.load(Ordering::SeqCst), 1);
        assert!(!owner.has_live_thread());
        assert!(!owner.schedule(key, Instant::now(), Box::new(|| TimerStep::Retired)));
    }
}
