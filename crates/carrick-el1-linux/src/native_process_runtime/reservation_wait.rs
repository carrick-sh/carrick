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
//! **Bounded.** A dying process gains no children, so each relative it must
//! reserve makes it wait at most once. The container's first process is the
//! exception: it adopts orphans, also while its own exit waits. That exit
//! claims every process, so it waits only for forks already running; its end
//! ends the others too (pid_namespaces(7)).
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

/// Which processes start no new fork while an exit waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HoldsBack {
    /// The one it waits for: a dying process gains no other relative.
    Reserved,
    /// All of them: the container's first process still adopts orphans.
    EveryProcess,
}

/// Every wait for a topology reservation, keyed by the reserved process.
/// Guarded by the graph lock.
pub(super) struct ReservationWaiters {
    rows: SmallMap<TaskKey, Row>,
    /// The container's first process, once its exit has waited.
    closing_init: Option<TaskKey>,
}

impl ReservationWaiters {
    pub(super) const fn new() -> Self {
        Self {
            rows: SmallMap::new(),
            closing_init: None,
        }
    }

    /// Publish `channel` once `reserved` is released.
    pub(super) fn enrol(
        &mut self,
        reserved: TaskKey,
        channel: Arc<WaitChannel>,
    ) -> ReservationWait {
        let observed = channel.generation.generation();
        let row = self.rows.get_or_insert_with(reserved, Row::default);
        if !row.waiters.iter().any(|held| Arc::ptr_eq(held, &channel)) {
            row.waiters.push(channel.clone());
        }
        ReservationWait { channel, observed }
    }

    /// [`Self::enrol`] for the exit of `exiting`, which also claims
    /// `reserved`, or every process, until [`Self::exit_ended`].
    pub(super) fn enrol_exit(
        &mut self,
        reserved: TaskKey,
        exiting: TaskKey,
        holds_back: HoldsBack,
        channel: Arc<WaitChannel>,
    ) -> ReservationWait {
        if holds_back == HoldsBack::EveryProcess {
            self.closing_init = Some(exiting);
        }
        let row = self.rows.get_or_insert_with(reserved, Row::default);
        if !row.claims.contains(&exiting) {
            row.claims.push(exiting);
        }
        self.enrol(reserved, channel)
    }

    /// Whether a waiting exit must reserve `process` before its next fork.
    pub(super) fn claimed(&self, process: &TaskKey) -> bool {
        self.closing_init.is_some()
            || self
                .rows
                .get(process)
                .is_some_and(|row| !row.claims.is_empty())
    }

    /// The fork that reserved `process` released it or rolled it back.
    pub(super) fn released(&mut self, process: &TaskKey) -> ReleasedWaiters {
        let Some(row) = self.rows.get_mut(process) else {
            return ReleasedWaiters(Vec::new());
        };
        let waiters = core::mem::take(&mut row.waiters);
        if row.claims.is_empty() {
            self.rows.remove(process);
        }
        ReleasedWaiters(waiters)
    }

    /// `exiting` has published its exit: drop its claims, and release the
    /// forks they held back.
    pub(super) fn exit_ended(&mut self, exiting: &TaskKey) -> ReleasedWaiters {
        let init_ended = self.closing_init.take_if(|init| init == exiting).is_some();
        let init_waits = self.closing_init.is_some();
        let mut released = Vec::new();
        self.rows.retain(|_, row| {
            let before = row.claims.len();
            row.claims.retain(|claimant| claimant != exiting);
            let ended = init_ended || row.claims.len() != before;
            if ended && row.claims.is_empty() && !init_waits {
                released.append(&mut row.waiters);
            }
            !(row.claims.is_empty() && row.waiters.is_empty())
        });
        ReleasedWaiters(released)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_process_custody::ProcessWake;
    use carrick_sched_core::process::{TaskId, TaskSerial};
    use core::num::{NonZeroI32, NonZeroU64};

    fn key(raw: i32) -> TaskKey {
        TaskKey {
            id: TaskId::from_registry_allocation(NonZeroI32::new(raw).unwrap()),
            serial: TaskSerial::from_registry_allocation(NonZeroU64::new(raw as u64).unwrap()),
        }
    }

    fn channel() -> Arc<WaitChannel> {
        Arc::new(WaitChannel {
            generation: ProcessWake::new(),
            mm: 1,
        })
    }

    fn assert_wakes(released: ReleasedWaiters, expected: &[&Arc<WaitChannel>]) {
        let released: Vec<_> = released.into_iter().collect();
        assert_eq!(released.len(), expected.len());
        for (released, expected) in released.iter().zip(expected) {
            assert!(Arc::ptr_eq(released, expected));
        }
    }

    /// Two children of one parent wait to exit, and that parent's next fork
    /// waits behind both: the release wakes the exits, and only the end of
    /// the last one wakes the fork.
    #[test]
    fn a_held_back_fork_waits_for_every_claimant() {
        let (parent, first, second) = (key(1), key(2), key(3));
        let (exits, fork) = ([channel(), channel()], channel());
        let mut waiters = ReservationWaiters::new();
        let _ = waiters.enrol_exit(parent, first, HoldsBack::Reserved, exits[0].clone());
        let _ = waiters.enrol_exit(parent, second, HoldsBack::Reserved, exits[1].clone());
        assert!(waiters.claimed(&parent));
        assert_wakes(waiters.released(&parent), &[&exits[0], &exits[1]]);
        assert!(waiters.claimed(&parent), "a release ends no claim");

        let _ = waiters.enrol(parent, fork.clone());
        assert_wakes(waiters.exit_ended(&first), &[]);
        assert!(waiters.claimed(&parent));
        assert_wakes(waiters.exit_ended(&second), &[&fork]);
        assert!(!waiters.claimed(&parent));
        assert!(
            waiters.rows.get(&parent).is_none(),
            "no row outlives its use"
        );
    }

    /// An exit may wait for several relatives in turn. Its end releases every
    /// claim, and nothing that another exit or birth still holds.
    #[test]
    fn an_ended_exit_drops_only_its_own_claims() {
        let (parent, child, exiting, other) = (key(1), key(2), key(3), key(4));
        let (exit, reaper) = (channel(), channel());
        let mut waiters = ReservationWaiters::new();
        let _ = waiters.enrol_exit(parent, exiting, HoldsBack::Reserved, exit.clone());
        assert_wakes(waiters.released(&parent), &[&exit]);
        let _ = waiters.enrol_exit(child, exiting, HoldsBack::Reserved, exit.clone());
        assert_wakes(waiters.released(&child), &[&exit]);
        // A sibling's `wait4` waits for a birth that no exit waits for.
        let _ = waiters.enrol(other, reaper.clone());

        assert_wakes(waiters.exit_ended(&exiting), &[]);
        assert!(!waiters.claimed(&parent) && !waiters.claimed(&child));
        assert_wakes(waiters.released(&other), &[&reaper]);
    }

    /// The first process adopts orphans while its exit waits, so that exit
    /// holds back every fork. Another exit's end doesn't let them go, a
    /// release does so only for its own waiters, and nothing is left behind.
    #[test]
    fn a_waiting_init_exit_holds_back_every_fork() {
        let (init, child, stranger, exiting) = (key(1), key(2), key(3), key(4));
        let (exit, other, fork) = (channel(), channel(), channel());
        let mut waiters = ReservationWaiters::new();
        let _ = waiters.enrol_exit(child, init, HoldsBack::EveryProcess, exit.clone());
        assert!(waiters.claimed(&stranger));
        let _ = waiters.enrol(stranger, fork.clone());
        let _ = waiters.enrol_exit(stranger, exiting, HoldsBack::Reserved, other.clone());
        assert_wakes(waiters.exit_ended(&exiting), &[]);
        assert_wakes(waiters.released(&child), &[&exit]);
        assert!(waiters.claimed(&stranger) && waiters.claimed(&child));

        assert_wakes(waiters.exit_ended(&init), &[&fork, &other]);
        assert!(!waiters.claimed(&stranger) && !waiters.claimed(&child));
        assert!(waiters.rows.get(&stranger).is_none() && waiters.rows.get(&child).is_none());
    }

    /// One waiter that enrols again before it is woken is published once.
    #[test]
    fn a_waiter_enrols_once() {
        let (parent, exiting) = (key(1), key(2));
        let exit = channel();
        let mut waiters = ReservationWaiters::new();
        let first = waiters.enrol_exit(parent, exiting, HoldsBack::Reserved, exit.clone());
        let again = waiters.enrol_exit(parent, exiting, HoldsBack::Reserved, exit.clone());
        assert_eq!(first.observed, again.observed);
        assert_wakes(waiters.released(&parent), &[&exit]);
        assert_wakes(waiters.released(&parent), &[]);
        assert_wakes(waiters.exit_ended(&exiting), &[]);
    }
}
