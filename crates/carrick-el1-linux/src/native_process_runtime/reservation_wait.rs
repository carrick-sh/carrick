//! Who waits for a process's topology reservation (#2095, #4386).
//!
//! A fork reserves the forking process in the process registry across its
//! whole MM preparation. Whoever needs that process meanwhile is answered
//! `Busy`: its own siblings' `wait4` and `fork`, and the exit of a relative,
//! which must reserve itself, its children, the process that adopts its
//! orphans and a parent that reaps automatically. `Busy` is "not now", so
//! each enrols here and parks; the holder publishes them once its
//! reservation is gone.
//!
//! An exit waits for the holder only, never for a queue behind it: it also
//! claims the process it waits for, and a claimed process starts no new
//! fork until that exit ends. Without the claim a parent that forks in a
//! loop could reserve itself again before each woken exit runs.
//!
//! **No cycle.** A fork held back here holds no reservation. A waiting exit
//! holds claims only: it takes and returns its own reservations inside one
//! graph-lock hold. A fork that holds a reservation never parks: every
//! refusal rolls the birth back before the fork reaches the code that parks.
//! So every chain is: held-back fork, waiting exit, running fork.
extern crate alloc;
use super::{SmallMap, WaitChannel};
use alloc::{sync::Arc, vec::Vec};
use carrick_sched_core::process::{TaskKey, wait::TaskWakeGeneration};

/// A waiter enrolled on a reservation's release, not yet parked. Only
/// enrolment builds one, under the graph-lock hold that saw the reservation,
/// so the release and its publication both follow `observed`: a park that
/// finds the channel's generation moved must rerun instead.
#[must_use = "park on this wait, or rerun the refused operation"]
pub(super) struct ReservationWait {
    pub(super) channel: Arc<WaitChannel>,
    pub(super) observed: TaskWakeGeneration,
}

/// Channels whose waiters may run again.
#[must_use = "publish every channel, or its waiter sleeps forever"]
pub(super) struct ReleasedWaiters(Vec<Arc<WaitChannel>>);

impl IntoIterator for ReleasedWaiters {
    type Item = Arc<WaitChannel>;
    type IntoIter = alloc::vec::IntoIter<Arc<WaitChannel>>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// What waits for one process.
#[derive(Default)]
struct Row {
    /// Published when the process's reservation is released, and when its
    /// last claim ends.
    waiters: Vec<Arc<WaitChannel>>,
    /// The waiting exits that must reserve this process.
    claims: Vec<TaskKey>,
}

/// Every wait for a topology reservation, keyed by the reserved process.
/// Guarded by the graph lock.
pub(super) struct ReservationWaiters(SmallMap<TaskKey, Row>);

impl ReservationWaiters {
    pub(super) const fn new() -> Self {
        Self(SmallMap::new())
    }

    /// Publish `channel` once `reserved` is released.
    pub(super) fn enrol(
        &mut self,
        reserved: TaskKey,
        channel: Arc<WaitChannel>,
    ) -> ReservationWait {
        let observed = channel.generation.generation();
        let row = self.0.get_or_insert_with(reserved, Row::default);
        if !row.waiters.iter().any(|held| Arc::ptr_eq(held, &channel)) {
            row.waiters.push(channel.clone());
        }
        ReservationWait { channel, observed }
    }

    /// [`Self::enrol`] for the exit of `exiting`, which also claims
    /// `reserved` until [`Self::exit_ended`].
    pub(super) fn enrol_exit(
        &mut self,
        reserved: TaskKey,
        exiting: TaskKey,
        channel: Arc<WaitChannel>,
    ) -> ReservationWait {
        let row = self.0.get_or_insert_with(reserved, Row::default);
        if !row.claims.contains(&exiting) {
            row.claims.push(exiting);
        }
        self.enrol(reserved, channel)
    }

    /// Whether a waiting exit must reserve `process` before its next fork.
    pub(super) fn claimed(&self, process: &TaskKey) -> bool {
        self.0
            .get(process)
            .is_some_and(|row| !row.claims.is_empty())
    }

    /// The fork that reserved `process` released it or rolled it back.
    pub(super) fn released(&mut self, process: &TaskKey) -> ReleasedWaiters {
        let Some(row) = self.0.get_mut(process) else {
            return ReleasedWaiters(Vec::new());
        };
        let waiters = core::mem::take(&mut row.waiters);
        if row.claims.is_empty() {
            self.0.remove(process);
        }
        ReleasedWaiters(waiters)
    }

    /// `exiting` has published its exit: drop its claims, and release the
    /// forks they held back.
    pub(super) fn exit_ended(&mut self, exiting: &TaskKey) -> ReleasedWaiters {
        let mut released = Vec::new();
        self.0.retain(|_, row| {
            let before = row.claims.len();
            row.claims.retain(|claimant| claimant != exiting);
            if row.claims.len() != before && row.claims.is_empty() {
                released.append(&mut row.waiters);
            }
            !(row.claims.is_empty() && row.waiters.is_empty())
        });
        ReleasedWaiters(released)
    }
}
