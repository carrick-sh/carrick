use crate::rt::object;
use crate::rt::{thread, Access, Accesses, Location, Synchronize, VersionVec};
use carrick_wire::wrong;

use std::sync::atomic::Ordering::{Acquire, Release};

use tracing::trace;
#[derive(Debug, Copy, Clone)]
pub(crate) struct Mutex {
    state: object::Ref<State>,
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub(super) enum Action {
    /// Take it, or wait for it
    Lock,

    /// Take it if it is free
    TryLock,

    /// Let it go
    Unlock,
}

#[derive(Debug)]
pub(super) struct State {
    /// If the mutex should establish sequential consistency.
    seq_cst: bool,

    /// `Some` when the mutex is in the locked state. The `thread::Id`
    /// references the thread that currently holds the mutex.
    lock: Option<thread::Id>,

    /// Tracks who took the mutex, or tried to
    last_access: Option<Access>,

    /// Each thread's last unlock
    unlocks: Accesses,

    /// Causality transfers between threads
    synchronize: Synchronize,
}

impl Mutex {
    pub(crate) fn new(seq_cst: bool) -> Mutex {
        super::execution(|execution| {
            let state = execution.objects.insert(State {
                seq_cst,
                lock: None,
                last_access: None,
                unlocks: Accesses::default(),
                synchronize: Synchronize::new(),
            });

            trace!(?state, ?seq_cst, "Mutex::new");

            Mutex { state }
        })
    }

    pub(crate) fn acquire_lock(&self, location: Location) {
        self.state
            .branch_disable(Action::Lock, self.is_locked(), location);
        assert!(self.post_acquire(), "expected to be able to acquire lock");
    }

    pub(crate) fn try_acquire_lock(&self, location: Location) -> bool {
        self.state.branch_action(Action::TryLock, location);
        self.post_acquire()
    }

    pub(crate) fn release_lock(&self, location: Location) {
        if super::may_branch() {
            self.state.branch_action(Action::Unlock, location);
        }

        super::execution(|execution| {
            let state = self.state.get_mut(&mut execution.objects);

            // Release the lock flag
            state.lock = None;

            // Execution has deadlocked, cleanup does not matter.
            if !execution.threads.is_active() {
                return;
            }

            state
                .synchronize
                .sync_store(&mut execution.threads, Release);

            if state.seq_cst {
                // Establish sequential consistency between the lock's operations.
                execution.threads.seq_cst();
            }

            let thread_id = execution.threads.active_id();

            for (id, thread) in execution.threads.iter_mut() {
                if id == thread_id {
                    continue;
                }

                let obj = thread
                    .operation
                    .as_ref()
                    .map(|operation| operation.object());

                if obj == Some(self.state.erase()) {
                    trace!(state = ?self.state, thread = ?id,
                        "Mutex::release_lock");
                    thread.set_runnable();
                }
            }
        });
    }

    fn post_acquire(&self) -> bool {
        super::execution(|execution| {
            let state = self.state.get_mut(&mut execution.objects);
            let thread_id = execution.threads.active_id();

            if state.lock.is_some() {
                return false;
            }

            // Set the lock to the current thread
            state.lock = Some(thread_id);

            dbg!(state.synchronize.sync_load(&mut execution.threads, Acquire));

            if state.seq_cst {
                // Establish sequential consistency between locks
                execution.threads.seq_cst();
            }

            // Block all **other** threads that wait for the mutex. One that only tries goes on.
            for (id, thread) in execution.threads.iter_mut() {
                if id == thread_id {
                    continue;
                }

                if let Some(operation) = thread.operation.as_ref() {
                    let waits = operation.action() == object::Action::Mutex(Action::Lock);
                    if operation.object() == self.state.erase()
                        && (waits || wrong!(WhoeverTriesIsBlocked))
                    {
                        let location = operation.location();
                        trace!(state = ?self.state, thread = ?id,
                            "Mutex::post_acquire");
                        thread.set_blocked(location);
                    }
                }
            }

            true
        })
    }

    /// Returns `true` if the mutex is currently locked
    fn is_locked(&self) -> bool {
        super::execution(|execution| {
            let is_locked = self.state.get(&execution.objects).lock.is_some();

            trace!(state = ?self.state, ?is_locked, "Mutex::is_locked");

            is_locked
        })
    }
}

impl State {
    /// Whoever takes it depends on everybody who took it or tried to, so the last of them is enough.
    /// Whoever tries may also come before an unlock instead of after it. Whoever waits can't. But its
    /// thread could have run until there, and with a limit on forced switches that is an order of its
    /// own: it needs one switch less than any other with the same outcome.
    pub(super) fn dependent_accesses(
        &self,
        action: Action,
        limited: bool,
    ) -> impl Iterator<Item = &Access> {
        let unlocks = match action {
            Action::TryLock => !wrong!(TryLockIgnoresUnlocks),
            _ => limited && !wrong!(WaitingIsNoStep),
        };
        self.last_access
            .iter()
            .chain(self.unlocks.iter().filter(move |_| unlocks))
    }

    pub(super) fn set_last_access(
        &mut self,
        action: Action,
        thread: thread::Id,
        path_id: usize,
        version: &VersionVec,
    ) {
        match action {
            Action::Unlock => self.unlocks.set(thread, path_id, version),
            _ => self.last_access = Some(Access::new(path_id, version)),
        }
    }
}
