//! Retained signal resources for an admitted fresh native process.
//! Signal and child-exit decisions remain in the shared Linux signal policy.
extern crate alloc;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use carrick_el1::lock::SpinLock;
use carrick_el1_abi::{JobStopWord, Lifecycle, ThreadLifecyclePage};
use carrick_personality_linux::signal::{EnqueueOutcome, PendingSignals, SignalInbox, StaleTarget};
use carrick_sched_core::process::exit::{
    DefaultSignalDisposition, ExitSignalDisposition, ExitSignalSource, ExitSignalState,
};
use carrick_sched_core::process::job_control::{
    BeginStopOutcome, GroupJobControl, JobEffects, JobPhase, JobReach, JobReport, MemberStop,
    ParkStopOutcome, StopEpoch, StopTicket, UnparkDecision,
};
use carrick_sched_core::process::{LinuxSignal, TaskKey};
use carrick_signal_core::SignalSet;
use carrick_signal_core::policy::{
    Action, ActionError, ActionInheritance, ActionTable, ChildEvent, ChildInterest, Disposition,
    SigBlockMask, SighandSharing, Signal, child_decision,
};
use core::ops::Deref;
use core::sync::atomic::{AtomicU64, Ordering};

/// Stable per-thread identity key for [`GroupJobControl`] membership.
/// Never a `RecordRef`, so rehoming preserves participation across record reuse.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub struct SignalMemberKey(core::num::NonZeroU64);

pub(crate) const STOP_SIGNAL_BITS: u64 =
    carrick_signal_core::policy::opposing_job_control_signals(Signal::CONT).bits();
pub(crate) const JOB_CONTROL_SIGNAL_BITS: u64 =
    Signal::KILL.bit() | Signal::CONT.bit() | STOP_SIGNAL_BITS;

static NEXT_SIGNAL_MEMBER_KEY: AtomicU64 = AtomicU64::new(1);

impl SignalMemberKey {
    fn next() -> Self {
        let raw = NEXT_SIGNAL_MEMBER_KEY.fetch_add(1, Ordering::Relaxed);
        Self(core::num::NonZeroU64::new(raw).unwrap_or(core::num::NonZeroU64::MIN))
    }
}

/// Outcome of dequeueing at a return checkpoint: a signal delivery, a newly
/// dequeued default stop with its invalidation ticket (`T1`), or an already
/// owed group stop (`T3`).
#[derive(Debug)]
pub enum CheckpointDelivery<T> {
    Signal(Signal, Option<alloc::boxed::Box<T>>, Action, bool),
    Stop(StopTicket),
    OwedStop(StopEpoch),
}

/// The retained thread control authority supplies the live typed mask.
pub trait BlockedMaskSource {
    fn blocked_mask(&self) -> SigBlockMask;
}
impl BlockedMaskSource for carrick_el1_abi::ThreadControlSlot {
    fn blocked_mask(&self) -> SigBlockMask {
        SigBlockMask::blocking_all_of(SignalSet::from_bits(self.blocked().0))
    }
}
impl BlockedMaskSource for carrick_el1_abi::NativePendingCustody<'_> {
    fn blocked_mask(&self) -> SigBlockMask {
        SigBlockMask::blocking_all_of(SignalSet::from_bits(self.blocked().0))
    }
}
impl<S: BlockedMaskSource + ?Sized> BlockedMaskSource for &S {
    fn blocked_mask(&self) -> SigBlockMask {
        (**self).blocked_mask()
    }
}
impl<S: BlockedMaskSource + ?Sized> BlockedMaskSource for Arc<S> {
    fn blocked_mask(&self) -> SigBlockMask {
        (**self).blocked_mask()
    }
}

/// What the queue asks of a thread's scheduler record before it gives the
/// thread a signal: can the ring end its wait, or make it reach a checkpoint?
/// A thread the host holds, or one parked on a record its control slot does
/// not name (#4366), would keep the signal while another could act on it.
pub trait SignalReach: Sync {
    fn reaches(
        &self,
        record: carrick_sched_core::RecordRef,
        control: &carrick_el1_abi::NativePendingCustody<'_>,
    ) -> bool;
}

/// What a queue change owes the threads it concerns, once its caller has
/// released the graph and signal locks.
#[must_use]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Settled {
    /// A thread was given a signal: collect and publish its wakes.
    given: bool,
    /// The host holds a wait of a thread that has a signal
    /// ([`JobEffects::signal_host_wait`]).
    host_wait: bool,
}

/// What [`SignalResources::choose_takers`] did.
#[derive(Clone, Copy, Default)]
struct Choice {
    /// Some thread now sees a different set of signals.
    changed: bool,
    /// Some thread was given a signal.
    given: bool,
}

/// Whose queue a signal goes to.
#[derive(Clone, Copy)]
enum SignalTarget {
    Thread(carrick_sched_core::RecordRef),
    Process {
        first: Option<carrick_sched_core::RecordRef>,
    },
}

/// One live thread, as the signal owner sees it.
struct SignalMember<'a, T> {
    record: carrick_sched_core::RecordRef,
    projection: Weak<NativeSignalProjection<'a, T>>,
    /// The caught process-directed signals this thread takes (#4350). It is the
    /// only one whose waits, checkpoint and pending word show them, so each
    /// ends exactly one thread's wait. No signal is in two threads' sets
    /// ([`SignalResources::give`]).
    given: SignalSet,
}

impl<T> SignalMember<'_, T> {
    /// The signals this thread could run a handler for now.
    fn takeable(&self) -> SignalSet {
        self.projection
            .upgrade()
            .map_or(SignalSet::EMPTY, |projection| {
                projection.takeable(self.record)
            })
    }
}

struct SignalResources<'a, T> {
    actions: ActionTable,
    inbox: SignalInbox<TaskKey, T>,
    /// Thread-directed signals (`tkill`, `tgkill`, a thread's own faults).
    member_pending: Vec<(carrick_sched_core::RecordRef, PendingSignals<T>)>,
    forced_faults: Vec<(carrick_sched_core::RecordRef, Signal)>,
    /// The process's threads, by record.
    members: Vec<SignalMember<'a, T>>,
    /// Every signal that is in a thread's `given`. A signal of `inbox` outside
    /// it is open: nobody could take it, and every thread sees it. One that a
    /// thread was given before it left stays here, and is chosen for again at
    /// the next [`SignalShared::settle`].
    given: SignalSet,
    job_control: GroupJobControl<SignalMemberKey>,
    wanted_members: Vec<SignalMemberKey>,
    /// True whenever any live member's `job_stop` word may be non-`CLEAR`.
    /// Guarded by `SignalShared`'s lock.
    job_words_dirty: core::sync::atomic::AtomicBool,
}

impl<'a, T> SignalResources<'a, T> {
    fn member_key_for(&self, record: carrick_sched_core::RecordRef) -> Option<SignalMemberKey> {
        self.members[self.member_index(record)?]
            .projection
            .upgrade()
            .map(|projection| projection.member_key)
    }

    fn remove_projection(
        &mut self,
        record: carrick_sched_core::RecordRef,
    ) -> Option<SignalMemberKey> {
        let index = self.member_index(record)?;
        let member = self.members.remove(index);
        member
            .projection
            .upgrade()
            .map(|projection| projection.member_key)
    }

    fn materialize_job_members(&mut self) {
        if self.job_control.phase() != JobPhase::Running {
            return;
        }
        self.members
            .retain(|member| member.projection.strong_count() != 0);
        let live_keys = self.members.iter().filter_map(|member| {
            member
                .projection
                .upgrade()
                .map(|projection| projection.member_key)
        });
        let _ = self.job_control.replace_members_while_running(live_keys);
    }

    fn sync_job_words(&self) {
        if !self.job_words_dirty.load(Ordering::Relaxed)
            && self.wanted_members.is_empty()
            && !self.job_control.phase().is_stopping_or_stopped()
        {
            return;
        }
        let mut any_nonzero = false;
        for member in &self.members {
            let Some(projection) = member.projection.upgrade() else {
                continue;
            };
            let word = if self.job_control.reach() != JobReach::Ring {
                JobStopWord::CLEAR
            } else {
                match self.job_control.member_stop(projection.member_key) {
                    MemberStop::Owed(epoch) => JobStopWord::owed(epoch.raw()),
                    MemberStop::Parked(_) => JobStopWord::CLEAR,
                    MemberStop::Clear => {
                        if self.wanted_members.contains(&projection.member_key) {
                            JobStopWord::wanted()
                        } else {
                            JobStopWord::CLEAR
                        }
                    }
                }
            };
            if word.raw() != 0 {
                any_nonzero = true;
            }
            projection.control.replace_job_stop(word);
        }
        self.job_words_dirty.store(any_nonzero, Ordering::Relaxed);
    }

    fn member_wants_stop(
        &self,
        record: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
    ) -> bool {
        if self.job_control.reach() != JobReach::Ring
            || self.job_control.exec_caller().is_some()
            || self.job_control.phase() == JobPhase::Terminal
        {
            return false;
        }
        let present = self.present_for(record);
        let forced = self
            .forced_faults
            .iter()
            .find_map(|(id, signal)| (*id == record).then_some(*signal));
        let selected =
            checkpoint_selection(&self.actions, present, forced, blocked, JobReach::Ring);
        let mut inspect = selected;
        while let Some(number) = inspect.lowest() {
            let Some(signal) = Signal::from_number(number) else {
                break;
            };
            if awaits_stop_custody(self.actions.action(signal), signal) {
                return true;
            }
            inspect = inspect.without(signal);
        }
        false
    }

    fn update_wanted_for_all_members(&mut self) {
        self.wanted_members.clear();
        if self.job_control.reach() != JobReach::Ring
            || self.job_control.phase() != JobPhase::Running
            || self.job_control.exec_caller().is_some()
        {
            return;
        }
        let mut wanted = Vec::new();
        for member in &self.members {
            let Some(projection) = member.projection.upgrade() else {
                continue;
            };
            let blocked = projection.blocked_mask();
            if self.member_wants_stop(member.record, blocked) {
                wanted.push(projection.member_key);
            }
        }
        self.wanted_members = wanted;
    }

    fn clear_wanted_if_requested(&mut self, effects: JobEffects) {
        if effects.clear_wanted_words {
            self.wanted_members.clear();
        }
    }

    fn apply_generation_side_effects(
        &mut self,
        signal: Signal,
        is_namespace_init: bool,
    ) -> JobEffects {
        let Some(linux_signal) = LinuxSignal::for_signal_number(signal.number()).ok() else {
            return JobEffects::NONE;
        };
        if carrick_signal_core::policy::is_stop(signal) {
            if self.job_control.reach() == JobReach::Ring
                && is_namespace_init
                && self.actions.action(signal).disposition == Disposition::Default
                && carrick_signal_core::policy::is_init_protected_default_signal(signal.number())
            {
                return JobEffects::NONE;
            }
            let (discard_sigcont, want, effects) =
                self.job_control.note_stop_generated(linux_signal);
            if discard_sigcont {
                let opposing = carrick_signal_core::policy::opposing_job_control_signals(signal);
                self.discard_from_all_queues(opposing);
            }
            let _ = want;
            effects
        } else if carrick_signal_core::policy::is_continue(signal) {
            let (discard_stops, effects) = self.job_control.note_continue_generated();
            if discard_stops {
                let opposing = carrick_signal_core::policy::opposing_job_control_signals(signal);
                self.discard_from_all_queues(opposing);
            }
            self.clear_wanted_if_requested(effects);
            effects
        } else if signal == Signal::KILL {
            let effects = self.job_control.note_kill_generated();
            self.clear_wanted_if_requested(effects);
            effects
        } else {
            JobEffects::NONE
        }
    }

    fn discard_from_all_queues(&mut self, selected: SignalSet) {
        self.inbox.pending_mut().discard(selected);
        let forced_faults = &self.forced_faults;
        for (record, pending) in self.member_pending.iter_mut() {
            let mut safe = selected;
            for (fault_rec, fault_sig) in forced_faults {
                if fault_rec == record {
                    safe = safe.without(*fault_sig);
                }
            }
            pending.discard(safe);
        }
        self.member_pending
            .retain(|(_, pending)| !pending.is_empty());
    }
}

impl<'a, T> SignalResources<'a, T> {
    fn member_index(&self, record: carrick_sched_core::RecordRef) -> Option<usize> {
        self.members
            .binary_search_by_key(&record, |member| member.record)
            .ok()
    }

    /// The pending signals `record` may act on: its own, and the process's
    /// except those given to another thread.
    fn present_for(&self, record: carrick_sched_core::RecordRef) -> SignalSet {
        let own = if self.given.is_empty() {
            SignalSet::EMPTY
        } else {
            self.member_index(record)
                .map_or(SignalSet::EMPTY, |index| self.members[index].given)
        };
        self.present_with(record, own)
    }

    /// [`Self::present_for`] the thread on `record`, which was given `own`.
    fn present_with(&self, record: carrick_sched_core::RecordRef, own: SignalSet) -> SignalSet {
        self.inbox
            .pending()
            .present()
            .difference(self.given.difference(own))
            .union(self.member_pending_set(record))
    }

    /// The process signals a handler will take. Every other disposition acts
    /// on the whole process or on nobody, so those signals have no one taker.
    fn caught_process_signals(&self) -> SignalSet {
        let mut left = self.inbox.pending().present();
        let mut caught = SignalSet::EMPTY;
        while let Some(signal) = left.lowest().and_then(Signal::from_number) {
            left = left.without(signal);
            if matches!(
                self.actions.action(signal).disposition,
                Disposition::Handler(_)
            ) {
                caught = caught.with(signal);
            }
        }
        caught
    }

    /// Whether more than one thread could take a signal. A process with one
    /// thread leaves every signal open: that thread is all who see it.
    fn has_choice(&self) -> bool {
        self.members.len() > 1
    }

    /// Drop each choice that no longer holds and choose for every caught
    /// signal without one.
    fn choose_takers(&mut self) -> Choice {
        if !self.has_choice() && self.given.is_empty() {
            return Choice::default();
        }
        let caught = self.caught_process_signals();
        let mut held = SignalSet::EMPTY;
        for member in &mut self.members {
            if !member.given.is_empty() {
                let holds = member.given.intersect(caught).intersect(member.takeable());
                member.given = holds;
                held = held.union(holds);
            }
        }
        let mut choice = Choice {
            changed: held != self.given,
            given: false,
        };
        self.given = held;
        let mut open = caught.difference(held);
        while let Some(signal) = open.lowest().and_then(Signal::from_number) {
            open = open.without(signal);
            if let Some(member) = self.choose(signal) {
                member.given = member.given.with(signal);
                self.given = self.given.with(signal);
                choice.changed = true;
                choice.given = true;
            }
        }
        choice
    }

    /// The thread that takes a process-directed `signal`: the main thread if
    /// it can, else the oldest that can (member keys grow with age). A thread
    /// that already holds a signal it hasn't taken comes after one that
    /// doesn't. Measured on Linux 6.12 (#4350).
    fn choose(&mut self, signal: Signal) -> Option<&mut SignalMember<'a, T>> {
        let mut first = None;
        for (index, member) in self.members.iter().enumerate() {
            let Some(projection) = member.projection.upgrade() else {
                continue;
            };
            let rank = (!member.given.is_empty(), projection.member_key);
            if projection.takeable(member.record).contains(signal)
                && first.is_none_or(|(best, _)| rank < best)
            {
                first = Some((rank, index));
            }
        }
        first.map(|(_, index)| &mut self.members[index])
    }

    /// Give `record` those of the caught `signals` it can take, whoever had
    /// them before.
    fn give(&mut self, record: carrick_sched_core::RecordRef, signals: SignalSet) {
        let Some(index) = self.member_index(record) else {
            return;
        };
        let signals = signals.intersect(self.members[index].takeable());
        for member in &mut self.members {
            member.given = member.given.difference(signals);
        }
        let member = &mut self.members[index];
        member.given = member.given.union(signals);
        self.given = self.given.union(signals);
    }

    fn member_pending_set(&self, record: carrick_sched_core::RecordRef) -> SignalSet {
        self.member_pending
            .binary_search_by_key(&record, |(record, _)| *record)
            .map_or(SignalSet::EMPTY, |index| {
                self.member_pending[index].1.present()
            })
    }
    fn member_pending_mut(
        &mut self,
        record: carrick_sched_core::RecordRef,
    ) -> &mut PendingSignals<T> {
        let index = match self
            .member_pending
            .binary_search_by_key(&record, |(record, _)| *record)
        {
            Ok(index) => index,
            Err(index) => {
                self.member_pending
                    .insert(index, (record, PendingSignals::default()));
                index
            }
        };
        &mut self.member_pending[index].1
    }
    /// Take the lowest signal of `selected`, which [`Self::present_for`] showed
    /// `record`, its own queue first on a tie.
    fn take_in(
        &mut self,
        record: carrick_sched_core::RecordRef,
        selected: SignalSet,
    ) -> Option<carrick_personality_linux::signal::PendingDelivery<T>> {
        let mut own = self.take_member_pending(record);
        let delivery = carrick_personality_linux::signal::take_pending(
            &mut own,
            self.inbox.pending_mut(),
            selected,
        );
        self.restore_member_pending(record, own);
        delivery
    }
    fn take_member_pending(&mut self, record: carrick_sched_core::RecordRef) -> PendingSignals<T> {
        self.member_pending
            .binary_search_by_key(&record, |(record, _)| *record)
            .map(|index| self.member_pending.remove(index).1)
            .unwrap_or_default()
    }
    fn restore_member_pending(
        &mut self,
        record: carrick_sched_core::RecordRef,
        pending: PendingSignals<T>,
    ) {
        if !pending.is_empty() {
            *self.member_pending_mut(record) = pending;
        }
    }
}

// The summary is conservative across native processes: a signal in another
// process may cause an extra slow checkpoint, but an empty/unblocked word can
// never hide work from the exact owner. Mutations serialize here; IRQ/fault
// return reads only the published atomic word.
static SUMMARY_COUNTS: SpinLock<[u64; 64]> = SpinLock::new([0; 64]);
static SUMMARY_WORD: AtomicU64 = AtomicU64::new(0);

pub(crate) fn pending_summary_word() -> u64 {
    SUMMARY_WORD.load(Ordering::Acquire)
}

fn publish_summary_delta(before: u64, after: u64) {
    if before == after {
        return;
    }
    let mut counts = SUMMARY_COUNTS.lock();
    let mut changed = before ^ after;
    while changed != 0 {
        let bit = changed & changed.wrapping_neg();
        let index = bit.trailing_zeros() as usize;
        if after & bit != 0 {
            counts[index] = counts[index].saturating_add(1);
        } else {
            counts[index] = counts[index].saturating_sub(1);
        }
        changed &= !bit;
    }
    let mut word = 0;
    for (index, count) in counts.iter().enumerate() {
        if *count != 0 {
            word |= 1u64 << index;
        }
    }
    SUMMARY_WORD.store(word, Ordering::Release);
}

#[derive(Clone, Copy)]
enum ProjectionUpdate {
    All,
    Member(carrick_sched_core::RecordRef),
    None,
}

struct SignalShared<'a, T> {
    page: &'a ThreadLifecyclePage,
    state: SpinLock<SignalResources<'a, T>>,
    summary: AtomicU64,
    process_summary: AtomicU64,
    #[cfg(test)]
    projection_visits: core::sync::atomic::AtomicUsize,
    #[cfg(test)]
    projection_stores: core::sync::atomic::AtomicUsize,
    #[cfg(test)]
    after_empty_check: SpinLock<Option<EmptyCheckHook<'a, T>>>,
    /// Monotonic latch set once `GroupJobControl` leaves its pristine
    /// `(Deferred, Running, empty)` state or sees a job-control signal.
    job_control_active: core::sync::atomic::AtomicBool,
}

/// Runs once, right after a deliverable check found nothing: the window a
/// concurrent signal publication can land in before the checker acts.
#[cfg(test)]
pub(crate) type EmptyCheckHook<'a, T> = Box<dyn FnOnce(&NativeProcessSignals<'a, T>) + Send + 'a>;

impl<'a, T> SignalShared<'a, T> {
    fn new(page: &'a ThreadLifecyclePage, resources: SignalResources<'a, T>) -> Self {
        let shared = Self {
            page,
            state: SpinLock::new(resources),
            summary: AtomicU64::new(0),
            process_summary: AtomicU64::new(0),
            #[cfg(test)]
            projection_visits: core::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            projection_stores: core::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            after_empty_check: SpinLock::new(None),
            job_control_active: core::sync::atomic::AtomicBool::new(false),
        };
        {
            let mut state = shared.state.lock();
            shared.refresh_summary(&mut state, ProjectionUpdate::All);
        }
        shared
    }

    /// Give each caught process signal to one thread, then publish what each
    /// thread sees. The words go out before the masks are read again, and a
    /// thread stores its mask before it reads its word (`SeqCst` on all four),
    /// so a mask that changed in between shows here or to its owner, which
    /// settles again ([`NativeProcessSignals::hand_on_blocked`]). An owner that
    /// sees it waits for this lock, so each thread costs at most one more pass.
    fn settle(&self, resources: &mut SignalResources<'a, T>, update: ProjectionUpdate) -> Settled {
        let mut settled = Settled::default();
        let mut update = Some(update);
        loop {
            let choice = resources.choose_takers();
            if choice.changed {
                update = Some(ProjectionUpdate::All);
            }
            settled.given |= choice.given;
            let Some(update) = update.take() else {
                return settled;
            };
            settled.host_wait |= self.refresh_summary(resources, update);
        }
    }

    /// `tid`, blocking only `blocked`, asks whether a signal ends its wait. A
    /// caught signal that nobody could take until now becomes its own, so it
    /// ends no other thread's wait too.
    fn claim_open(
        &self,
        resources: &mut SignalResources<'a, T>,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
    ) {
        if !resources.has_choice() {
            return;
        }
        let open = blocked
            .select(resources.caught_process_signals())
            .difference(resources.given);
        if !open.is_empty() {
            resources.give(tid, open);
            self.refresh_summary(resources, ProjectionUpdate::All);
        }
    }

    /// Publish what the queues hold. `true`: the host holds a wait of a thread
    /// that sees a signal published here, so an enqueue owes that wait the
    /// owner-wait doorbell ([`JobEffects::signal_host_wait`]).
    fn refresh_summary(
        &self,
        resources: &mut SignalResources<'a, T>,
        update: ProjectionUpdate,
    ) -> bool {
        let queued = resources.inbox.pending().present();
        if !resources.given.difference(queued).is_empty() {
            for member in &mut resources.members {
                member.given = member.given.intersect(queued);
            }
            resources.given = resources.given.intersect(queued);
        }
        let resources = &*resources;
        let process = queued.bits();
        let mut present = process;
        for (_, pending) in &resources.member_pending {
            present |= pending.present().bits();
        }
        for (_, signal) in &resources.forced_faults {
            present |= signal.bit();
        }
        // A process queue change affects every member. A thread queue change
        // affects only its exact record, regardless of unrelated live members.
        // The queue lock serializes this cache with every projection publication.
        let update = if self.process_summary.swap(process, Ordering::Relaxed) != process {
            ProjectionUpdate::All
        } else {
            update
        };
        let mut host_wait = false;
        match update {
            ProjectionUpdate::All => {
                for member in &resources.members {
                    #[cfg(test)]
                    self.projection_visits.fetch_add(1, Ordering::Relaxed);
                    host_wait |= self.publish_projection(resources, member);
                }
            }
            ProjectionUpdate::Member(record) => {
                if let Ok(index) = resources.members.binary_search_by(|member| {
                    #[cfg(test)]
                    self.projection_visits.fetch_add(1, Ordering::Relaxed);
                    member.record.cmp(&record)
                }) {
                    host_wait = self.publish_projection(resources, &resources.members[index]);
                }
            }
            ProjectionUpdate::None => {}
        }
        let before = self.summary.swap(present, Ordering::Relaxed);
        publish_summary_delta(before, present);
        // Publish `native_pending` (above, SeqCst) BEFORE `job_stop` (SeqCst)
        // so any lock-free reader observing `Wanted` also observes the stop
        // in `native_pending` (#4261 rev-3 P1-2).
        if self.job_control_active.load(Ordering::Relaxed) {
            resources.sync_job_words();
        }
        host_wait
    }
    fn publish_projection(
        &self,
        resources: &SignalResources<'a, T>,
        member: &SignalMember<'a, T>,
    ) -> bool {
        let Some(projection) = member.projection.upgrade() else {
            return false;
        };
        let pending = resources.present_with(member.record, member.given).bits();
        #[cfg(test)]
        self.projection_stores.fetch_add(1, Ordering::Relaxed);
        projection
            .control
            .replace_given(carrick_el1_abi::PendingSignals(member.given.bits()));
        let host_wait = projection
            .control
            .replace_from_locked_queue(carrick_el1_abi::PendingSignals(pending));
        host_wait && pending != 0
    }
}

impl<'a, T> Deref for SignalShared<'a, T> {
    type Target = SpinLock<SignalResources<'a, T>>;
    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

impl<'a, T> Drop for SignalShared<'a, T> {
    fn drop(&mut self) {
        publish_summary_delta(self.summary.load(Ordering::Relaxed), 0);
    }
}
// Default stops await process-owner stop/wait-event custody. Both wait
// interruption and dequeue selection must leave them pending.
fn awaits_stop_custody(action: Action, signal: Signal) -> bool {
    action.disposition == Disposition::Default
        && carrick_signal_core::policy::default_delivery(signal)
            == carrick_signal_core::policy::Delivery::Stop
}
/// The pending signals a return checkpoint may dequeue for one thread: a
/// pending SIGKILL alone, else its forced fault alone, else every entry
/// `blocked` admits. Default stops stay pending while [`JobReach::Deferred`]
/// and are selectable under [`JobReach::Ring`] (when `exec_caller` is none and
/// the phase is not `Terminal`). [`NativeProcessSignals::take_checkpoint_delivery`]
/// and [`NativeProcessSignals::has_return_work`] share this single rule (#3229).
fn checkpoint_selection(
    actions: &ActionTable,
    present: SignalSet,
    forced: Option<Signal>,
    blocked: SigBlockMask,
    reach: JobReach,
) -> SignalSet {
    let mut selected = if present.contains(Signal::KILL) {
        SignalSet::EMPTY.with(Signal::KILL)
    } else if let Some(signal) = forced {
        SignalSet::EMPTY.with(signal)
    } else {
        blocked.select(present)
    };
    if reach == JobReach::Deferred && selected.bits() & STOP_SIGNAL_BITS != 0 {
        let mut inspect = selected;
        while let Some(number) = inspect.lowest() {
            let Some(signal) = Signal::from_number(number) else {
                break;
            };
            if awaits_stop_custody(actions.action(signal), signal) {
                selected = selected.without(signal);
            }
            inspect = inspect.without(signal);
        }
    }
    selected
}
/// A retained member's read-only projection of its native pending queue.
/// It cannot dequeue signals. The final member snapshot releases both this
/// projection and exact-incarnation control custody before slot reuse.
pub struct NativeSignalProjection<'a, T> {
    owner: Weak<SignalShared<'a, T>>,
    control: carrick_el1_abi::NativePendingCustody<'a>,
    member_key: SignalMemberKey,
    reach: &'a dyn SignalReach,
    /// The signals this thread waits for in `rt_sigtimedwait`
    /// ([`AwaitedSignals`]).
    awaits: AtomicU64,
}
/// A thread's claim on the signals it waits for in `rt_sigtimedwait`. While it
/// lives the thread can take them although it blocks them, as on Linux 6.12
/// (#4350). The wait owns it, so both end together.
///
/// Ending it raises the thread's mask as far as the choice is concerned, and
/// pairs with [`SignalShared::settle`] as a mask does: this stores `awaits` and
/// the thread's checkpoint then reads its given word; `settle` stores the word
/// and then reads `awaits` (`SeqCst` on all four). A signal the thread was
/// given and did not take is handed on there.
pub struct AwaitedSignals<'a, T> {
    set: SignalSet,
    projection: Weak<NativeSignalProjection<'a, T>>,
}
impl<T> Drop for AwaitedSignals<'_, T> {
    fn drop(&mut self) {
        if let Some(projection) = self.projection.upgrade() {
            projection.awaits.store(0, Ordering::SeqCst);
        }
    }
}
impl<T> NativeSignalProjection<'_, T> {
    pub fn member_key(&self) -> SignalMemberKey {
        self.member_key
    }
    pub fn blocked_mask(&self) -> SigBlockMask {
        self.control.blocked_mask()
    }
    /// The signals this thread, on `record`, could run a handler for now.
    fn takeable(&self, record: carrick_sched_core::RecordRef) -> SignalSet {
        if self.reach.reaches(record, &self.control) {
            let unblocked = !self.control.blocked_after_publication().0;
            SignalSet::from_bits(unblocked | self.awaits.load(Ordering::SeqCst))
        } else {
            SignalSet::EMPTY
        }
    }
    pub fn rehome(&self, record: carrick_sched_core::RecordRef) {
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        let mut state = owner.lock();
        let Some(index) = state
            .members
            .iter()
            .position(|member| member.projection.as_ptr() == core::ptr::from_ref(self))
        else {
            return;
        };
        if state.members[index].record == record {
            return;
        }
        let mut member = state.members.remove(index);
        let previous = core::mem::replace(&mut member.record, record);
        let index = state
            .members
            .partition_point(|member| member.record < record);
        state.members.insert(index, member);
        let pending = state.take_member_pending(previous);
        state.restore_member_pending(record, pending);
        for (current, _) in &mut state.forced_faults {
            if *current == previous {
                *current = record;
            }
        }
        owner.refresh_summary(&mut state, ProjectionUpdate::Member(record));
    }
}
/// One actual sighand and pending owner, retained by exact task handles.
pub struct NativeProcessSignals<'a, T> {
    key: TaskKey,
    resources: Arc<SignalShared<'a, T>>,
}
impl<'a, T> Clone for NativeProcessSignals<'a, T> {
    fn clone(&self) -> Self {
        Self {
            key: self.key,
            resources: self.resources.clone(),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalActionError {
    Stale,
    Action(ActionError),
}
/// A fork snapshot cannot receive signals before its own lifecycle is admitted.
pub struct NativeForkSignals<T> {
    key: TaskKey,
    actions: ActionTable,
    inbox: SignalInbox<TaskKey, T>,
}

impl<T> NativeForkSignals<T> {
    pub fn admit(self, page: &ThreadLifecyclePage) -> NativeProcessSignals<'_, T> {
        NativeProcessSignals {
            key: self.key,
            resources: Arc::new(SignalShared::new(
                page,
                SignalResources {
                    actions: self.actions,
                    inbox: self.inbox,
                    member_pending: Vec::new(),
                    forced_faults: Vec::new(),
                    members: Vec::new(),
                    given: SignalSet::EMPTY,
                    job_control: GroupJobControl::new(JobReach::Deferred),
                    wanted_members: Vec::new(),
                    job_words_dirty: core::sync::atomic::AtomicBool::new(false),
                },
            )),
        }
    }
}

impl<'a, T> NativeProcessSignals<'a, T> {
    /// Fresh native-root admission owns the initial default actions and empty
    /// pending queue. This does not claim to import another launcher's sighand.
    pub fn fresh_root(key: TaskKey, page: &'a ThreadLifecyclePage) -> Self {
        Self {
            key,
            resources: Arc::new(SignalShared::new(
                page,
                SignalResources {
                    actions: ActionTable::default(),
                    inbox: SignalInbox::new(key),
                    member_pending: Vec::new(),
                    forced_faults: Vec::new(),
                    members: Vec::new(),
                    given: SignalSet::EMPTY,
                    job_control: GroupJobControl::new(JobReach::Deferred),
                    wanted_members: Vec::new(),
                    job_words_dirty: core::sync::atomic::AtomicBool::new(false),
                },
            )),
        }
    }
    pub fn key(&self) -> TaskKey {
        self.key
    }
    pub fn project_member(
        &self,
        record: carrick_sched_core::RecordRef,
        control: carrick_el1_abi::NativePendingCustody<'a>,
        reach: &'a dyn SignalReach,
    ) -> Arc<NativeSignalProjection<'a, T>> {
        self.project_member_with_reach(record, control, reach).0
    }
    pub fn project_member_with_reach(
        &self,
        record: carrick_sched_core::RecordRef,
        control: carrick_el1_abi::NativePendingCustody<'a>,
        reach: &'a dyn SignalReach,
    ) -> (Arc<NativeSignalProjection<'a, T>>, MemberStop, JobEffects) {
        let member_key = SignalMemberKey::next();
        let projection = Arc::new(NativeSignalProjection {
            owner: Arc::downgrade(&self.resources),
            control,
            member_key,
            reach,
            awaits: AtomicU64::new(0),
        });
        let mut resources = self.resources.lock();
        resources
            .members
            .retain(|member| member.projection.strong_count() != 0);
        let index = resources
            .members
            .partition_point(|member| member.record < record);
        resources.members.insert(
            index,
            SignalMember {
                record,
                projection: Arc::downgrade(&projection),
                given: SignalSet::EMPTY,
            },
        );
        let (member_stop, effects) = if resources.job_control.phase() == JobPhase::Running {
            (MemberStop::Clear, JobEffects::NONE)
        } else {
            resources.job_control.member_joined(member_key)
        };
        self.resources
            .refresh_summary(&mut resources, ProjectionUpdate::Member(record));
        if !resources.inbox.pending().is_empty() {
            // A signal queued for a process with one thread gets its taker
            // here, with the second one. That owes nobody a wake: the older
            // thread has seen the signal, and the new one hasn't run yet.
            let _ = self
                .resources
                .settle(&mut resources, ProjectionUpdate::None);
        }
        (projection, member_stop, effects)
    }
    /// Update cached [`JobReach`] and return the non-interrupting mask under
    /// one signal-leaf lock acquisition.
    pub fn sync_reach_and_non_interrupting(&self, reach: JobReach) -> SignalSet {
        let mut resources = self.resources.lock();
        let effects = resources.job_control.set_reach(reach);
        if reach == JobReach::Ring {
            self.resources
                .job_control_active
                .store(true, Ordering::Release);
        }
        if effects.sync_non_interrupting {
            let any_pending = !resources.inbox.pending().present().is_empty()
                || !resources.member_pending.is_empty();
            if reach == JobReach::Ring {
                if any_pending || resources.job_control.phase() != JobPhase::Running {
                    resources.update_wanted_for_all_members();
                }
            } else if !resources.wanted_members.is_empty() {
                resources.wanted_members.clear();
            }
            if resources.job_words_dirty.load(Ordering::Relaxed)
                || !resources.wanted_members.is_empty()
                || resources.job_control.phase().is_stopping_or_stopped()
            {
                resources.sync_job_words();
            }
        }
        resources.actions.non_interrupting_signals()
    }
    pub fn set_job_reach(&self, reach: JobReach) -> JobEffects {
        let mut resources = self.resources.lock();
        let effects = resources.job_control.set_reach(reach);
        if reach == JobReach::Ring {
            self.resources
                .job_control_active
                .store(true, Ordering::Release);
        }
        if effects.sync_non_interrupting {
            let any_pending = !resources.inbox.pending().present().is_empty()
                || !resources.member_pending.is_empty();
            if reach == JobReach::Ring {
                if any_pending || resources.job_control.phase() != JobPhase::Running {
                    resources.update_wanted_for_all_members();
                }
            } else if !resources.wanted_members.is_empty() {
                resources.wanted_members.clear();
            }
            if resources.job_words_dirty.load(Ordering::Relaxed)
                || !resources.wanted_members.is_empty()
                || resources.job_control.phase().is_stopping_or_stopped()
            {
                resources.sync_job_words();
            }
        }
        effects
    }
    pub fn job_control_active(&self) -> bool {
        self.resources.job_control_active.load(Ordering::Acquire)
    }
    pub fn job_reach(&self) -> JobReach {
        self.resources.lock().job_control.reach()
    }
    pub fn job_phase(&self) -> JobPhase {
        self.resources.lock().job_control.phase()
    }
    pub fn job_epoch(&self) -> StopEpoch {
        self.resources.lock().job_control.epoch()
    }
    pub fn is_member_parked_in_stop(&self, record: carrick_sched_core::RecordRef) -> bool {
        let resources = self.resources.lock();
        let Some(member_key) = resources.member_key_for(record) else {
            return false;
        };
        matches!(
            resources.job_control.member_stop(member_key),
            MemberStop::Parked(_)
        )
    }
    pub fn clear_wanted_if_masked(
        &self,
        record: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
    ) {
        let mut resources = self.resources.lock();
        if resources.job_control.reach() != JobReach::Ring {
            return;
        }
        let Some(member_key) = resources.member_key_for(record) else {
            return;
        };
        if resources.wanted_members.contains(&member_key)
            && !resources.member_wants_stop(record, blocked)
        {
            resources.wanted_members.retain(|k| *k != member_key);
            resources.sync_job_words();
        }
    }
    pub fn begin_stop(
        &self,
        ticket: StopTicket,
        group_orphaned: bool,
    ) -> (BeginStopOutcome, JobEffects) {
        let mut resources = self.resources.lock();
        self.resources
            .job_control_active
            .store(true, Ordering::Release);
        // Pairs with the SeqCst fence after dropping `signal_projection` in
        // member retirement so neither side can miss the other.
        core::sync::atomic::fence(Ordering::SeqCst);
        if resources.job_control.phase() == JobPhase::Running
            && resources.job_control.reach() == JobReach::Ring
            && resources.job_control.exec_caller().is_none()
        {
            resources.materialize_job_members();
        }
        let (outcome, effects) = resources.job_control.begin_stop(ticket, group_orphaned);
        resources.clear_wanted_if_requested(effects);
        if matches!(outcome, BeginStopOutcome::Started(_)) {
            resources.wanted_members.clear();
        }
        resources.sync_job_words();
        (outcome, effects)
    }
    pub fn park_member_for_stop(
        &self,
        record: carrick_sched_core::RecordRef,
        epoch: StopEpoch,
    ) -> (ParkStopOutcome, JobEffects) {
        let mut resources = self.resources.lock();
        let Some(member_key) = resources.member_key_for(record) else {
            return (ParkStopOutcome::Refused, JobEffects::NONE);
        };
        let (outcome, effects) = resources.job_control.park_member(member_key, epoch);
        resources.sync_job_words();
        (outcome, effects)
    }
    pub fn unpark_stop_decision(
        &self,
        record: carrick_sched_core::RecordRef,
        parked_epoch: StopEpoch,
        terminal_requested: bool,
    ) -> UnparkDecision {
        let resources = self.resources.lock();
        let Some(member_key) = resources.member_key_for(record) else {
            return if terminal_requested || resources.job_control.phase() == JobPhase::Terminal {
                UnparkDecision::Retire
            } else {
                UnparkDecision::Leave
            };
        };
        let kill_pending = resources.present_for(record).contains(Signal::KILL);
        resources.job_control.unpark_decision(
            member_key,
            parked_epoch,
            terminal_requested,
            kill_pending,
        )
    }
    pub fn begin_closing_exit(&self) -> JobEffects {
        let mut resources = self.resources.lock();
        let effects = resources.job_control.begin_closing_exit();
        if !resources.wanted_members.is_empty() {
            resources.clear_wanted_if_requested(effects);
        }
        if resources.job_words_dirty.load(Ordering::Relaxed) || !resources.wanted_members.is_empty()
        {
            resources.sync_job_words();
        }
        effects
    }
    pub fn begin_closing_exec(&self, caller: carrick_sched_core::RecordRef) -> JobEffects {
        let mut resources = self.resources.lock();
        let Some(member_key) = resources.member_key_for(caller) else {
            return JobEffects::NONE;
        };
        let effects = resources.job_control.begin_closing_exec(member_key);
        resources.clear_wanted_if_requested(effects);
        resources.sync_job_words();
        effects
    }
    fn member_left_key_locked(
        resources: &mut SignalResources<'a, T>,
        member_key: SignalMemberKey,
    ) -> JobEffects {
        if resources.job_control.phase() == JobPhase::Running
            && resources.wanted_members.is_empty()
            && !resources.job_words_dirty.load(Ordering::Relaxed)
            && resources.job_control.members().is_empty()
        {
            return JobEffects::NONE;
        }
        if !resources.wanted_members.is_empty() {
            resources.wanted_members.retain(|k| *k != member_key);
        }
        let effects = resources.job_control.member_left(member_key);
        resources.sync_job_words();
        effects
    }
    pub fn member_left_retired(
        &self,
        record: carrick_sched_core::RecordRef,
        known_key: Option<SignalMemberKey>,
    ) -> JobEffects {
        let mut resources = self.resources.lock();
        let removed_key = resources.remove_projection(record);
        let Some(member_key) = known_key.or(removed_key) else {
            return JobEffects::NONE;
        };
        Self::member_left_key_locked(&mut resources, member_key)
    }
    pub fn member_left(&self, record: carrick_sched_core::RecordRef) -> JobEffects {
        self.member_left_retired(record, None)
    }
    pub fn wait_job_event(
        &self,
        include_stopped: bool,
        include_continued: bool,
        consume: bool,
    ) -> Option<JobReport> {
        self.resources
            .lock()
            .job_control
            .wait_event(include_stopped, include_continued, consume)
    }
    /// Whether `stop_wanted()` holds for `tid` (#4261 J3): `JobReach::Ring`
    /// and either the checkpoint selection contains a default stop or the
    /// member is `Wanted`/`Owed` for an active stop epoch.
    pub fn stop_wanted(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
        is_namespace_init: bool,
    ) -> bool {
        if !self.resources.job_control_active.load(Ordering::Acquire) {
            return false;
        }
        let resources = self.resources.lock();
        if resources.job_control.reach() != JobReach::Ring
            || resources.job_control.exec_caller().is_some()
            || resources.job_control.phase() == JobPhase::Terminal
        {
            return false;
        }
        if resources.job_control.phase() == JobPhase::Running
            && resources.wanted_members.is_empty()
            && resources.inbox.pending().present().is_empty()
            && resources.member_pending.is_empty()
        {
            return false;
        }
        if let Some(member_key) = resources.member_key_for(tid) {
            if matches!(
                resources.job_control.member_stop(member_key),
                MemberStop::Owed(_)
            ) {
                return true;
            }
            if resources.wanted_members.contains(&member_key) {
                return true;
            }
        }
        let present = resources.present_for(tid);
        let mut selected = blocked.select(present);
        while let Some(number) = selected.lowest() {
            let Some(signal) = Signal::from_number(number) else {
                break;
            };
            let action = resources.actions.action(signal);
            let init_protected = is_namespace_init
                && action.disposition == Disposition::Default
                && carrick_signal_core::policy::is_init_protected_default_signal(signal.number());
            if !init_protected && awaits_stop_custody(action, signal) {
                return true;
            }
            selected = selected.without(signal);
        }
        false
    }
    /// Future rt_sigaction adapters update this authority after wire validation.
    pub fn install_action(
        &self,
        key: TaskKey,
        signal: Signal,
        action: Action,
    ) -> Result<Action, SignalActionError> {
        if key != self.key {
            return Err(SignalActionError::Stale);
        }
        let mut resources = self.resources.lock();
        let old = resources
            .actions
            .install(signal, action)
            .map_err(SignalActionError::Action)?;
        if action.disposition == Disposition::Ignore {
            let selected = SignalSet::EMPTY.with(signal);
            resources.inbox.pending_mut().discard(selected);
            let SignalResources {
                member_pending,
                forced_faults,
                ..
            } = &mut *resources;
            for (record, pending) in member_pending.iter_mut() {
                if !forced_faults.contains(&(*record, signal)) {
                    pending.discard(selected);
                }
            }
            member_pending.retain(|(_, pending)| !pending.is_empty());
            self.resources
                .refresh_summary(&mut resources, ProjectionUpdate::All);
        } else if self.resources.job_control_active.load(Ordering::Relaxed)
            && carrick_signal_core::policy::is_stop(signal)
            && resources.job_control.reach() == JobReach::Ring
        {
            resources.update_wanted_for_all_members();
            resources.sync_job_words();
        }
        Ok(old)
    }
    pub fn forced_action(&self, signal: Signal, blocked: SigBlockMask) -> Action {
        let mut resources = self.resources.lock();
        let action = resources.actions.action(signal);
        if blocked.contains(signal) || action.disposition == Disposition::Ignore {
            let _ = resources.actions.install(signal, Action::default());
            Action::default()
        } else {
            resources.actions.prepare_delivery(
                signal,
                &mut carrick_signal_core::policy::MaskState::new(blocked),
            );
            action
        }
    }
    pub fn force_sigsegv(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
        info: Option<T>,
    ) {
        self.force_fault(tid, Signal::SEGV, blocked, info);
    }
    pub fn force_fault(
        &self,
        tid: carrick_sched_core::RecordRef,
        signal: Signal,
        blocked: SigBlockMask,
        info: Option<T>,
    ) {
        let mut resources = self.resources.lock();
        if !resources.forced_faults.contains(&(tid, signal)) {
            resources.forced_faults.push((tid, signal));
        }
        if blocked.contains(signal)
            || resources.actions.action(signal).disposition == Disposition::Ignore
        {
            let _ = resources.actions.install(signal, Action::default());
        }
        resources.member_pending_mut(tid).enqueue(signal, info);
        self.resources
            .refresh_summary(&mut resources, ProjectionUpdate::Member(tid));
    }
    pub fn action(&self, signal: Signal) -> Action {
        self.resources.lock().actions.action(signal)
    }
    pub fn non_interrupting_signals(&self) -> SignalSet {
        let resources = self.resources.lock();
        let mut set = resources.actions.non_interrupting_signals();
        // #4261 rev-3 / #4267 oracle: a default SIGCONT interrupts no Ring wait.
        if self.resources.job_control_active.load(Ordering::Relaxed)
            && resources.job_control.reach() == JobReach::Ring
            && resources.actions.action(Signal::CONT).disposition == Disposition::Default
        {
            set = set.with(Signal::CONT);
        }
        for (_, signal) in &resources.forced_faults {
            set = set.without(*signal);
        }
        set
    }
    /// [`Self::enqueue_with_effects`] for tests that check the queues only: it drops
    /// the effects, and with them a host wait's doorbell.
    #[cfg(any(test, feature = "host-test"))]
    pub fn enqueue(
        &self,
        key: TaskKey,
        signal: Signal,
        info: Option<T>,
    ) -> Result<EnqueueOutcome, StaleTarget> {
        let (outcome, _effects) = self.enqueue_with_effects(key, signal, info, None, false)?;
        Ok(outcome)
    }
    /// Queue a process-directed signal and choose the thread that takes it
    /// ([`SignalResources::choose`]). `first` is the thread to ask before the
    /// main one: the thread a `kill` named, or the one whose wait the host
    /// already ended for this signal.
    pub fn enqueue_with_effects(
        &self,
        key: TaskKey,
        signal: Signal,
        info: Option<T>,
        first: Option<carrick_sched_core::RecordRef>,
        is_namespace_init: bool,
    ) -> Result<(EnqueueOutcome, JobEffects), StaleTarget> {
        if key != self.key {
            return Err(StaleTarget);
        }
        self.publish_fatal(signal);
        let target = SignalTarget::Process { first };
        Ok(self.enqueue_locked(
            &mut self.resources.lock(),
            target,
            signal,
            info,
            is_namespace_init,
        ))
    }
    #[cfg(any(test, feature = "host-test"))]
    pub fn enqueue_thread(
        &self,
        tid: carrick_sched_core::RecordRef,
        signal: Signal,
        info: Option<T>,
    ) -> EnqueueOutcome {
        self.enqueue_thread_with_effects(tid, signal, info, false).0
    }
    pub fn enqueue_thread_with_effects(
        &self,
        tid: carrick_sched_core::RecordRef,
        signal: Signal,
        info: Option<T>,
        is_namespace_init: bool,
    ) -> (EnqueueOutcome, JobEffects) {
        self.publish_fatal(signal);
        self.enqueue_locked(
            &mut self.resources.lock(),
            SignalTarget::Thread(tid),
            signal,
            info,
            is_namespace_init,
        )
    }
    pub fn enqueue_thread_unless_ignored(
        &self,
        tid: carrick_sched_core::RecordRef,
        signal: Signal,
        info: Option<T>,
    ) -> Option<EnqueueOutcome> {
        self.publish_fatal(signal);
        let mut resources = self.resources.lock();
        if resources.actions.action(signal).disposition == Disposition::Ignore {
            return None;
        }
        let target = SignalTarget::Thread(tid);
        let (outcome, _effects) = self.enqueue_locked(&mut resources, target, signal, info, false);
        Some(outcome)
    }
    fn publish_fatal(&self, signal: Signal) {
        if signal == Signal::KILL {
            self.resources
                .page
                .process_exit_custody()
                .publish_cancellation(carrick_core::terminal::ProcessCancellation::FatalSignal);
        }
    }
    /// The one enqueue: the job-control effects of generating `signal`, its
    /// queue, the thread that takes it, and the published pending words.
    fn enqueue_locked(
        &self,
        resources: &mut SignalResources<'a, T>,
        target: SignalTarget,
        signal: Signal,
        info: Option<T>,
        is_namespace_init: bool,
    ) -> (EnqueueOutcome, JobEffects) {
        let is_jc = signal.bit() & JOB_CONTROL_SIGNAL_BITS != 0;
        let mut effects = if is_jc {
            self.resources
                .job_control_active
                .store(true, Ordering::Release);
            resources.apply_generation_side_effects(signal, is_namespace_init)
        } else {
            JobEffects::NONE
        };
        let outcome = match target {
            SignalTarget::Thread(tid) => resources.member_pending_mut(tid).enqueue(signal, info),
            SignalTarget::Process { first } => {
                let outcome = resources.inbox.pending_mut().enqueue(signal, info);
                if let Some(first) = first {
                    let caught = resources.caught_process_signals();
                    resources.give(first, caught.intersect(SignalSet::EMPTY.with(signal)));
                }
                outcome
            }
        };
        if is_jc
            && signal.bit() & STOP_SIGNAL_BITS != 0
            && resources.job_control.reach() == JobReach::Ring
            && resources.job_control.phase() == JobPhase::Running
            && resources.job_control.exec_caller().is_none()
        {
            resources.update_wanted_for_all_members();
        }
        // Only a caller that collects the process's wakes may choose a taker:
        // a thread-directed signal wakes its own thread and nobody else.
        effects.signal_host_wait = match target {
            SignalTarget::Thread(tid) => self
                .resources
                .refresh_summary(resources, ProjectionUpdate::Member(tid)),
            SignalTarget::Process { .. } => {
                self.resources
                    .settle(resources, ProjectionUpdate::None)
                    .host_wait
            }
        };
        (outcome, effects)
    }
    pub fn pending_set(&self, tid: carrick_sched_core::RecordRef) -> SignalSet {
        let resources = self.resources.lock();
        let proc = resources.inbox.pending().present();
        let member = resources.member_pending_set(tid);
        proc.union(member)
    }
    /// Process-directed signals currently queued in the shared inbox.
    pub fn process_pending_set(&self) -> SignalSet {
        self.resources.lock().inbox.pending().present()
    }
    pub fn has_deliverable(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
    ) -> bool {
        self.has_deliverable_with_init(tid, blocked, false)
    }
    pub fn has_deliverable_with_init(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
        is_namespace_init: bool,
    ) -> bool {
        let deliverable = self.deliverable_now_with_init(tid, blocked, is_namespace_init);
        #[cfg(test)]
        if !deliverable {
            let hook = self.resources.after_empty_check.lock().take();
            if let Some(hook) = hook {
                hook(self);
            }
        }
        deliverable
    }
    /// A default-action termination may end a retained internal service.
    /// Caught signals stay pending through exec even though they interrupt
    /// ordinary user waits; ignored and blocked signals cannot cancel it.
    pub fn has_default_terminating_deliverable(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
    ) -> bool {
        self.has_default_terminating_deliverable_with_init(tid, blocked, false)
    }
    pub fn has_default_terminating_deliverable_with_init(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
        is_namespace_init: bool,
    ) -> bool {
        self.default_terminating_deliverable_with_init(tid, blocked, is_namespace_init)
            .is_some()
    }
    /// Preserve the fatal signal selected at service cancellation even when
    /// another member consumes the pending entry before its ACK arrives.
    pub fn default_terminating_deliverable(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
    ) -> Option<Signal> {
        self.default_terminating_deliverable_with_init(tid, blocked, false)
    }
    pub fn default_terminating_deliverable_with_init(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
        is_namespace_init: bool,
    ) -> Option<Signal> {
        let resources = self.resources.lock();
        let present = resources.present_for(tid);
        Self::default_terminating_in_present(&resources, tid, present, blocked, is_namespace_init)
    }
    fn default_terminating_in_present(
        resources: &SignalResources<T>,
        tid: carrick_sched_core::RecordRef,
        present: SignalSet,
        blocked: SigBlockMask,
        is_namespace_init: bool,
    ) -> Option<Signal> {
        let mut selected = blocked.select(present);
        while let Some(number) = selected.lowest() {
            let Some(signal) = Signal::from_number(number) else {
                break;
            };
            let init_protected = is_namespace_init
                && !resources.forced_faults.contains(&(tid, signal))
                && carrick_signal_core::policy::is_init_protected_default_signal(signal.number());
            if !init_protected
                && resources.actions.action(signal).disposition == Disposition::Default
                && matches!(
                    carrick_signal_core::policy::default_delivery(signal),
                    carrick_signal_core::policy::Delivery::Terminate { .. }
                )
            {
                return Some(signal);
            }
            selected = selected.without(signal);
        }
        None
    }
    /// Arm `hook` to run after the next deliverable check that finds nothing.
    #[cfg(all(test, not(target_os = "macos")))]
    pub(crate) fn after_next_empty_check(&self, hook: EmptyCheckHook<'a, T>) {
        let previous = self.resources.after_empty_check.lock().replace(hook);
        assert!(previous.is_none(), "one armed empty-check hook");
    }
    fn deliverable_now_with_init(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
        is_namespace_init: bool,
    ) -> bool {
        let mut resources = self.resources.lock();
        self.resources.claim_open(&mut resources, tid, blocked);
        let present = resources.present_for(tid);
        // POSIX defers all non-SIGKILL delivery while stopped in `JobStopPark`.
        let job_active = self.resources.job_control_active.load(Ordering::Relaxed);
        if job_active
            && let Some(member_key) = resources.member_key_for(tid)
            && matches!(
                resources.job_control.member_stop(member_key),
                MemberStop::Parked(_)
            )
        {
            return present.contains(Signal::KILL);
        }
        let reach = if job_active {
            resources.job_control.reach()
        } else {
            JobReach::Deferred
        };
        Self::deliverable_in_present(&resources, present, blocked, is_namespace_init, reach)
            || resources.forced_faults.iter().any(|(id, _)| *id == tid)
    }
    fn deliverable_in_present(
        resources: &SignalResources<T>,
        present: SignalSet,
        blocked: SigBlockMask,
        is_namespace_init: bool,
        reach: JobReach,
    ) -> bool {
        let mut selected = blocked.select(present);
        while let Some(number) = selected.lowest() {
            let Some(signal) = Signal::from_number(number) else {
                return false;
            };
            let action = resources.actions.action(signal);
            let skip_default = action.disposition == Disposition::Default
                && ((is_namespace_init
                    && carrick_signal_core::policy::is_init_protected_default_signal(
                        signal.number(),
                    ))
                    || (reach == JobReach::Ring
                        && carrick_signal_core::policy::is_continue(signal))
                    || carrick_signal_core::policy::default_delivery(signal)
                        == carrick_signal_core::policy::Delivery::Stop);
            if !skip_default && carrick_signal_core::policy::action_interrupts_wait(signal, action)
            {
                return true;
            }
            selected = selected.without(signal);
        }
        false
    }
    /// Whether a return checkpoint owes `tid` a dequeue (#3229): whether
    /// `checkpoint_selection`, the set `take_deliverable` dequeues from, is
    /// non-empty. An ignored entry counts (the checkpoint discards it, so it
    /// can never surface later through `rt_sigpending` or a newly installed
    /// handler); a default stop does not (it stays pending for the stop
    /// owner, and entering for it would never consume it). Wider than
    /// [`Self::has_deliverable`], which answers only whether a signal
    /// interrupts a wait.
    pub fn has_return_work(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
    ) -> bool {
        let resources = self.resources.lock();
        let job_active = self.resources.job_control_active.load(Ordering::Relaxed);
        if (!job_active || resources.job_control.phase() == JobPhase::Running)
            && resources.inbox.pending().present().is_empty()
            && resources.member_pending.is_empty()
            && resources.forced_faults.is_empty()
        {
            return false;
        }
        let effective_reach = if job_active {
            let reach = resources.job_control.reach();
            if reach == JobReach::Ring
                && resources.job_control.phase().is_stopping_or_stopped()
                && resources.job_control.exec_caller().is_none()
                && let Some(member_key) = resources.member_key_for(tid)
                && matches!(
                    resources.job_control.member_stop(member_key),
                    MemberStop::Owed(_)
                )
            {
                return true;
            }
            if reach == JobReach::Ring
                && resources.job_control.exec_caller().is_none()
                && resources.job_control.phase() != JobPhase::Terminal
            {
                JobReach::Ring
            } else {
                JobReach::Deferred
            }
        } else {
            JobReach::Deferred
        };
        let present = resources.present_for(tid);
        let forced = resources
            .forced_faults
            .iter()
            .find_map(|(id, signal)| (*id == tid).then_some(*signal));
        checkpoint_selection(
            &resources.actions,
            present,
            forced,
            blocked,
            effective_reach,
        )
        .lowest()
        .is_some()
    }
    pub fn take_deliverable(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
    ) -> Option<(Signal, Option<T>, Action)> {
        self.take_deliverable_with_forced(tid, blocked, false)
            .map(|(signal, info, action, _forced)| (signal, info, action))
    }
    pub fn take_deliverable_with_forced(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
        is_namespace_init: bool,
    ) -> Option<(Signal, Option<T>, Action, bool)> {
        match self.take_checkpoint_delivery(tid, blocked, is_namespace_init)? {
            CheckpointDelivery::Signal(sig, info, action, forced) => {
                Some((sig, info.map(|info| *info), action, forced))
            }
            CheckpointDelivery::Stop(_) | CheckpointDelivery::OwedStop(_) => None,
        }
    }
    /// Single return-checkpoint dequeue rule (C0):
    /// `SIGKILL` -> forced fault -> owed group stop -> unblocked signal
    /// (including default stop when `JobReach::Ring`, `exec_caller.is_none()`,
    /// and `phase != Terminal`).
    pub fn take_checkpoint_delivery(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
        is_namespace_init: bool,
    ) -> Option<CheckpointDelivery<T>> {
        self.take_checkpoint_delivery_with_restore(tid, blocked, None, is_namespace_init)
            .map(|(delivery, _)| delivery)
    }
    /// Like [`Self::take_checkpoint_delivery`], also handling a completed
    /// temporary-mask wait (`rt_sigsuspend`, `ppoll`, `pselect6`, `epoll_pwait`)
    /// whose persistent mask `saved_blocked` is being restored at this same
    /// checkpoint. Returns `(delivery, restored_saved_mask)`.
    ///
    /// If `blocked` (the temporary mask) admits a normal signal `sig_t` that is
    /// also unblocked in `saved_blocked`, and `saved_blocked` admits a lower-
    /// numbered deliverable signal `sig_s`, deliver `sig_s` under `saved_blocked`
    /// first (`sigsuspend_blocks_usr1_across_stop`, matching Linux 6.12).
    #[inline(never)]
    pub fn take_checkpoint_delivery_with_restore(
        &self,
        tid: carrick_sched_core::RecordRef,
        blocked: SigBlockMask,
        saved_blocked: Option<SigBlockMask>,
        is_namespace_init: bool,
    ) -> Option<(CheckpointDelivery<T>, bool)> {
        let mut active_blocked = blocked;
        let mut restored = false;
        loop {
            let mut resources = self.resources.lock();
            let forced = resources
                .forced_faults
                .iter()
                .find_map(|(id, signal)| (*id == tid).then_some(*signal));
            let present = resources.present_for(tid);
            let job_active = self.resources.job_control_active.load(Ordering::Relaxed);
            let effective_reach = if job_active
                && resources.job_control.reach() == JobReach::Ring
                && resources.job_control.exec_caller().is_none()
                && resources.job_control.phase() != JobPhase::Terminal
            {
                JobReach::Ring
            } else {
                JobReach::Deferred
            };
            let unblocked = checkpoint_selection(
                &resources.actions,
                present,
                forced,
                active_blocked,
                effective_reach,
            );
            // C0: owed group stop runs after SIGKILL and forced faults, before ordinary signals.
            if job_active
                && effective_reach == JobReach::Ring
                && resources.job_control.phase().is_stopping_or_stopped()
                && !present.contains(Signal::KILL)
                && forced.is_none()
                && let Some(key) = resources.member_key_for(tid)
                && let MemberStop::Owed(epoch) = resources.job_control.member_stop(key)
            {
                return Some((CheckpointDelivery::OwedStop(epoch), restored));
            }
            if let Some(orig) = saved_blocked
                && !restored
                && orig != active_blocked
                && !present.contains(Signal::KILL)
                && forced.is_none()
            {
                let first_deliverable = |mask: SigBlockMask| -> Option<Signal> {
                    let mut cand = checkpoint_selection(
                        &resources.actions,
                        present,
                        None,
                        mask,
                        effective_reach,
                    );
                    while let Some(num) = cand.lowest() {
                        let sig = Signal::from_number(num)?;
                        let action = resources.actions.action(sig);
                        let default_kind = carrick_signal_core::policy::default_delivery(sig);
                        let skip = action.disposition == Disposition::Ignore
                            || (action.disposition == Disposition::Default
                                && (default_kind == carrick_signal_core::policy::Delivery::Ignore
                                    || (effective_reach == JobReach::Ring
                                        && default_kind
                                            == carrick_signal_core::policy::Delivery::Continue)
                                    || (is_namespace_init
                                        && carrick_signal_core::policy::is_init_protected_default_signal(
                                            sig.number(),
                                        ))));
                        if !skip {
                            return Some(sig);
                        }
                        cand = cand.without(sig);
                    }
                    None
                };
                if let Some(sig_t) = first_deliverable(active_blocked)
                    && !(effective_reach == JobReach::Ring
                        && awaits_stop_custody(resources.actions.action(sig_t), sig_t))
                    && orig.select(SignalSet::EMPTY.with(sig_t)).contains(sig_t)
                    && let Some(sig_s) = first_deliverable(orig)
                    && sig_s.number() < sig_t.number()
                {
                    active_blocked = orig;
                    restored = true;
                    continue;
                }
            }
            let delivery = resources.take_in(tid, unblocked);
            self.resources
                .refresh_summary(&mut resources, ProjectionUpdate::Member(tid));
            let delivery = delivery?;
            let signal = delivery.entry.signal;
            let forced = forced == Some(signal);
            if forced {
                resources
                    .forced_faults
                    .retain(|pair| *pair != (tid, signal));
                self.resources
                    .refresh_summary(&mut resources, ProjectionUpdate::Member(tid));
            }
            let action = resources.actions.action(signal);
            if action.disposition == Disposition::Ignore {
                continue;
            }
            if action.disposition == Disposition::Default {
                let default_kind = carrick_signal_core::policy::default_delivery(signal);
                if default_kind == carrick_signal_core::policy::Delivery::Ignore
                    || (effective_reach == JobReach::Ring
                        && default_kind == carrick_signal_core::policy::Delivery::Continue)
                    || (!forced
                        && is_namespace_init
                        && carrick_signal_core::policy::is_init_protected_default_signal(
                            signal.number(),
                        ))
                {
                    continue;
                }
                if job_active
                    && effective_reach == JobReach::Ring
                    && awaits_stop_custody(action, signal)
                {
                    resources.update_wanted_for_all_members();
                    resources.sync_job_words();
                    if let Ok(linux_signal) = LinuxSignal::for_signal_number(signal.number()) {
                        let invalidation =
                            resources.job_control.generation_for_dequeue(linux_signal);
                        return Some((
                            CheckpointDelivery::Stop(StopTicket {
                                signal: linux_signal,
                                invalidation,
                            }),
                            restored,
                        ));
                    }
                    continue;
                }
            }
            resources.actions.prepare_delivery(
                signal,
                &mut carrick_signal_core::policy::MaskState::new(active_blocked),
            );
            return Some((
                CheckpointDelivery::Signal(
                    signal,
                    delivery.entry.info.map(alloc::boxed::Box::new),
                    action,
                    forced,
                ),
                restored,
            ));
        }
    }
    /// Start an `rt_sigtimedwait` for `set`: take a signal that is queued now,
    /// whichever thread it was given to, or claim the next ones.
    pub fn begin_timedwait(
        &self,
        tid: carrick_sched_core::RecordRef,
        set: SignalSet,
    ) -> Result<(Signal, Option<T>), AwaitedSignals<'a, T>> {
        let mut resources = self.resources.lock();
        let queued = resources
            .inbox
            .pending()
            .present()
            .union(resources.member_pending_set(tid));
        if let Some(taken) = self.take_waited(&mut resources, tid, set.intersect(queued)) {
            return Ok(taken);
        }
        let projection = resources
            .member_index(tid)
            .map(|index| resources.members[index].projection.clone())
            .unwrap_or_default();
        if let Some(projection) = projection.upgrade() {
            projection.awaits.store(set.bits(), Ordering::SeqCst);
        }
        Err(AwaitedSignals { set, projection })
    }
    /// Take a signal `tid` waits for that no other thread was given.
    pub fn take_awaited(
        &self,
        tid: carrick_sched_core::RecordRef,
        awaited: &AwaitedSignals<'a, T>,
    ) -> Option<(Signal, Option<T>)> {
        let mut resources = self.resources.lock();
        let set = awaited.set.intersect(resources.present_for(tid));
        self.take_waited(&mut resources, tid, set)
    }
    fn take_waited(
        &self,
        resources: &mut SignalResources<'a, T>,
        tid: carrick_sched_core::RecordRef,
        set: SignalSet,
    ) -> Option<(Signal, Option<T>)> {
        let delivery = resources.take_in(tid, set)?;
        self.resources
            .refresh_summary(resources, ProjectionUpdate::Member(tid));
        Some((delivery.entry.signal, delivery.entry.info))
    }
    /// Discard a retiring member's thread-directed pending signals and forced
    /// faults through the existing projection custody, and choose again for
    /// the process-directed signals it was given. Returns the process-directed
    /// signals still queued, whose wakes the caller collects, with the effects
    /// a sibling's host wait is owed.
    pub fn discard_thread_pending(
        &self,
        tid: carrick_sched_core::RecordRef,
    ) -> (SignalSet, JobEffects) {
        let mut resources = self.resources.lock();
        drop(resources.take_member_pending(tid));
        resources.forced_faults.retain(|(record, _)| *record != tid);
        resources
            .members
            .retain(|member| member.record != tid || member.projection.strong_count() != 0);
        let host_wait = self
            .resources
            .settle(&mut resources, ProjectionUpdate::Member(tid))
            .host_wait;
        let remaining = resources.inbox.pending().present();
        let effects = JobEffects {
            signal_host_wait: host_wait && !remaining.is_empty(),
            ..JobEffects::NONE
        };
        (remaining, effects)
    }
    /// Choose again for signals whose thread now blocks them. `Some`: another
    /// thread was given one, so its wakes are owed, with these effects.
    pub fn hand_on_blocked(&self) -> Option<JobEffects> {
        let mut resources = self.resources.lock();
        let settled = self
            .resources
            .settle(&mut resources, ProjectionUpdate::None);
        settled.given.then_some(JobEffects {
            signal_host_wait: settled.host_wait,
            ..JobEffects::NONE
        })
    }
    pub fn reset_for_exec(&self) {
        let mut res = self.resources.lock();
        res.actions = res.actions.clone_for_exec();
    }
    pub fn reset_for_exec_survivor(&self, survivor: carrick_sched_core::RecordRef) {
        let mut res = self.resources.lock();
        res.actions = res.actions.clone_for_exec();
        res.member_pending.retain(|(record, _)| *record == survivor);
        res.forced_faults.retain(|(record, _)| *record == survivor);
        res.members
            .retain(|member| member.record == survivor && member.projection.strong_count() != 0);
        if let Some(survivor_key) = res.member_key_for(survivor) {
            let old_caller = res.job_control.exec_caller().unwrap_or(survivor_key);
            let _ = res.job_control.exec_committed(old_caller, survivor_key);
        }
        res.update_wanted_for_all_members();
        res.sync_job_words();
        // The survivor is the caller: its own return checkpoint takes what it
        // is given, so nobody is owed a wake.
        let _ = self
            .resources
            .settle(&mut res, ProjectionUpdate::Member(survivor));
    }
    pub fn pending_count(&self) -> usize {
        self.resources.lock().inbox.pending().len()
    }
    pub fn for_fork(&self, child: TaskKey) -> Option<NativeForkSignals<T>> {
        let source = self.resources.lock();
        let ActionInheritance::Copied(actions) =
            source.actions.for_clone(self.key, SighandSharing::Copy)
        else {
            return None;
        };
        Some(NativeForkSignals {
            key: child,
            actions,
            inbox: source.inbox.for_fork(child),
        })
    }
    pub fn autoreaps_children(&self) -> bool {
        child_decision(
            self.action(Signal::CHLD),
            ChildEvent::Exited,
            ChildInterest::default(),
        )
        .auto_reap
    }
    pub fn exit_source<M: BlockedMaskSource>(&self, mask: M) -> NativeExitSignals<'a, T, M> {
        NativeExitSignals {
            signals: self.clone(),
            mask,
        }
    }
}

/// Native signal locks are leaves: their operations never acquire the process
/// graph or scheduler buckets. Exit delivery may sample them while retaining
/// graph custody to select and notify the same live parent generation.
pub struct NativeExitSignals<'a, T, M> {
    signals: NativeProcessSignals<'a, T>,
    mask: M,
}
impl<'a, T, M: BlockedMaskSource> ExitSignalSource for NativeExitSignals<'a, T, M> {
    fn exit_signal_state(&self, signal: LinuxSignal) -> ExitSignalState {
        let Some(signal) = Signal::from_number(signal.raw()) else {
            super::dispatch::invalid_completion(super::dispatch::NativeInvariant::SignalNumber)
        };
        let action = self.signals.action(signal);
        let disposition = match action.disposition {
            Disposition::Default => ExitSignalDisposition::Default,
            Disposition::Ignore => ExitSignalDisposition::Ignore,
            Disposition::Handler(_) => ExitSignalDisposition::Caught,
        };
        let default_disposition = match carrick_signal_core::policy::default_delivery(signal) {
            carrick_signal_core::policy::Delivery::Ignore => DefaultSignalDisposition::Ignore,
            _ => DefaultSignalDisposition::Deliver,
        };
        ExitSignalState {
            disposition,
            default_disposition,
            blocked: self.mask.blocked_mask().contains(signal),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use carrick_sched_core::process::TaskSerial;
    use carrick_signal_core::policy::{Disposition, HandlerAddress};
    fn key(raw: i32, serial: u64) -> TaskKey {
        TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(raw).unwrap(),
            serial: TaskSerial::from_raw_u64(serial).unwrap(),
        }
    }
    /// The ring reaches every thread.
    struct Everywhere;
    impl SignalReach for Everywhere {
        fn reaches(
            &self,
            _: carrick_sched_core::RecordRef,
            _: &carrick_el1_abi::NativePendingCustody<'_>,
        ) -> bool {
            true
        }
    }
    fn caught() -> Action {
        Action {
            disposition: Disposition::Handler(HandlerAddress(0x400000)),
            ..Action::default()
        }
    }
    fn fresh<'a, T>(key: TaskKey) -> NativeProcessSignals<'a, T> {
        NativeProcessSignals::fresh_root(
            key,
            alloc::boxed::Box::leak(alloc::boxed::Box::new(ThreadLifecyclePage::new())),
        )
    }

    #[test]
    fn fatal_cancellation_survives_native_dequeue_and_fork_gets_fresh_authority() {
        let page = ThreadLifecyclePage::new();
        let task = key(41, 11);
        let signals = NativeProcessSignals::<()>::fresh_root(task, &page);
        assert!(signals.enqueue(key(42, 12), Signal::KILL, None).is_err());
        assert_eq!(page.process_exit_custody().cancellation(), None);
        signals.enqueue(task, Signal::KILL, None).unwrap();
        // The recipient takes delivery; cancellation remains process-wide.
        let recipient = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(1).unwrap(),
            incarnation: 1,
        };
        assert_eq!(
            signals
                .take_deliverable(recipient, SigBlockMask::NONE)
                .unwrap()
                .0,
            Signal::KILL
        );
        assert_eq!(signals.pending_count(), 0);
        assert_eq!(
            page.process_exit_custody().cancellation(),
            Some(carrick_core::terminal::ProcessCancellation::FatalSignal)
        );
        let child_page = ThreadLifecyclePage::new();
        let _child = signals.for_fork(key(42, 12)).unwrap().admit(&child_page);
        assert_eq!(child_page.process_exit_custody().cancellation(), None);
    }

    #[test]
    fn thread_signal_projection_work_is_bounded_by_lookup_depth() {
        for population in [1usize, 8, 32, 128] {
            let controls: Vec<_> = (0..population)
                .map(|_| carrick_el1_abi::ThreadControlSlot::new())
                .collect();
            let signals = fresh::<()>(key(41, 11));
            let record = |index: usize| carrick_sched_core::RecordRef {
                id: carrick_sched_core::RecordId::from_raw((index + 1) as u32).unwrap(),
                incarnation: 1,
            };
            // Reverse registration catches an accidentally unsorted lookup table.
            let _projections: Vec<_> = (0..population)
                .rev()
                .map(|index| {
                    signals.project_member(
                        record(index),
                        carrick_el1_abi::NativePendingCustody::try_admit(Arc::new(
                            carrick_core::lifecycle::MemberControlCustody::retain(&controls[index])
                                .unwrap(),
                        ))
                        .unwrap(),
                        &Everywhere,
                    )
                })
                .collect();
            signals
                .resources
                .projection_visits
                .store(0, Ordering::Relaxed);
            signals
                .resources
                .projection_stores
                .store(0, Ordering::Relaxed);
            let target = population / 2;
            signals.enqueue_thread(record(target), Signal::ALRM, None);
            for (index, control) in controls.iter().enumerate() {
                assert_eq!(
                    control.pending().load().0,
                    if index == target {
                        Signal::ALRM.bit()
                    } else {
                        0
                    }
                );
            }
            assert_eq!(
                signals
                    .take_deliverable(record(target), SigBlockMask::NONE)
                    .unwrap()
                    .0,
                Signal::ALRM
            );
            assert!(
                controls
                    .iter()
                    .all(|control| control.pending().load().0 == 0)
            );
            let visits = signals.resources.projection_visits.load(Ordering::Relaxed);
            let budget = 2 * (population.ilog2() as usize + 2);
            assert!(
                visits <= budget,
                "{population} members: {visits} visits > {budget}"
            );
            assert_eq!(
                signals.resources.projection_stores.load(Ordering::Relaxed),
                2
            );
        }
    }

    #[test]
    fn process_projection_updates_cover_late_members_and_rehomes() {
        let first = carrick_el1_abi::ThreadControlSlot::new();
        let second = carrick_el1_abi::ThreadControlSlot::new();
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let record = |id| carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(id).unwrap(),
            incarnation: 1,
        };
        let first_projection = signals.project_member(
            record(1),
            carrick_el1_abi::NativePendingCustody::try_admit(Arc::new(
                carrick_core::lifecycle::MemberControlCustody::retain(&first).unwrap(),
            ))
            .unwrap(),
            &Everywhere,
        );
        signals.enqueue(task, Signal::KILL, None).unwrap();
        let _second_projection = signals.project_member(
            record(2),
            carrick_el1_abi::NativePendingCustody::try_admit(Arc::new(
                carrick_core::lifecycle::MemberControlCustody::retain(&second).unwrap(),
            ))
            .unwrap(),
            &Everywhere,
        );
        first_projection.rehome(record(3));
        assert_eq!(first.pending().load().0, Signal::KILL.bit());
        assert_eq!(second.pending().load().0, Signal::KILL.bit());
        assert_eq!(
            signals
                .take_deliverable(record(2), SigBlockMask::NONE)
                .unwrap()
                .0,
            Signal::KILL
        );
        assert_eq!(first.pending().load().0, 0);
        assert_eq!(second.pending().load().0, 0);

        // Ordinary process and per-thread signals retain full pending words.
        signals.enqueue_thread(record(3), Signal::STOP, None);
        signals.enqueue(task, Signal::ALRM, None).unwrap();
        assert_eq!(
            first.pending().load().0,
            Signal::STOP.bit() | Signal::ALRM.bit()
        );
        assert_eq!(second.pending().load().0, Signal::ALRM.bit());
        signals
            .install_action(
                task,
                Signal::ALRM,
                Action {
                    disposition: Disposition::Ignore,
                    ..Action::default()
                },
            )
            .unwrap();
        assert_eq!(first.pending().load().0, Signal::STOP.bit());
        assert_eq!(second.pending().load().0, 0);
    }

    #[test]
    fn native_pending_projection_keeps_exact_member_and_rehomed_queue() {
        let first = carrick_el1_abi::ThreadControlSlot::new();
        let second = carrick_el1_abi::ThreadControlSlot::new();
        let signals = fresh::<()>(key(41, 11));
        let first_custody =
            Arc::new(carrick_core::lifecycle::MemberControlCustody::retain(&first).unwrap());
        let second_custody =
            Arc::new(carrick_core::lifecycle::MemberControlCustody::retain(&second).unwrap());
        let record = |id| carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(id).unwrap(),
            incarnation: 1,
        };
        let first_projection = signals.project_member(
            record(1),
            carrick_el1_abi::NativePendingCustody::try_admit(first_custody).unwrap(),
            &Everywhere,
        );
        let _second_projection = signals.project_member(
            record(2),
            carrick_el1_abi::NativePendingCustody::try_admit(second_custody).unwrap(),
            &Everywhere,
        );
        signals.enqueue_thread(record(1), Signal::STOP, None);
        assert_eq!(first.pending().load().0, Signal::STOP.bit());
        assert_eq!(second.pending().load().0, 0);
        signals.enqueue(key(41, 11), Signal::ALRM, None).unwrap();
        assert_eq!(second.pending().load().0, Signal::ALRM.bit());
        first_projection.rehome(record(3));
        assert!(signals.pending_set(record(3)).contains(Signal::STOP));
        assert!(!signals.pending_set(record(1)).contains(Signal::STOP));
        signals.enqueue_thread(record(2), Signal::KILL, None);
        assert_eq!(first.pending().load().0 & Signal::KILL.bit(), 0);
        assert_ne!(second.pending().load().0 & Signal::KILL.bit(), 0);
        assert_eq!(
            signals
                .take_deliverable(record(2), SigBlockMask::NONE)
                .unwrap()
                .0,
            Signal::KILL
        );
        assert_eq!(second.pending().load().0 & Signal::KILL.bit(), 0);
        drop(first_projection);
        assert_eq!(first.pending().load().0, 0);
    }

    #[test]
    fn duplicate_member_projection_must_preserve_pending() {
        let control = carrick_el1_abi::ThreadControlSlot::new();
        let custody =
            Arc::new(carrick_core::lifecycle::MemberControlCustody::retain(&control).unwrap());
        let signals = fresh::<()>(key(41, 11));
        let record = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(1).unwrap(),
            incarnation: 1,
        };
        let projection = signals.project_member(
            record,
            carrick_el1_abi::NativePendingCustody::try_admit(custody.clone()).unwrap(),
            &Everywhere,
        );
        signals.enqueue_thread(record, Signal::KILL, None);
        let duplicate = carrick_el1_abi::NativePendingCustody::try_admit(custody);
        assert_eq!(
            duplicate.err(),
            Some(carrick_el1_abi::NativePendingAlreadyAdmitted)
        );
        let shared = projection.clone();
        drop(shared);
        assert_eq!(control.pending().load().0, Signal::KILL.bit());
        assert!(signals.pending_set(record).contains(Signal::KILL));
        drop(projection);
        assert_eq!(control.pending().load().0, 0);
    }

    #[test]
    fn process_sigint_waits_for_unblocked_worker_and_survives_exec() {
        let task = key(41, 11);
        let signals = fresh::<u32>(task);
        let main = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(1).unwrap(),
            incarnation: 7,
        };
        let worker = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(2).unwrap(),
            incarnation: 9,
        };
        let sigint = Signal::from_number(2).unwrap();
        signals.enqueue(task, sigint, Some(77)).unwrap();
        let blocked_main = SigBlockMask::blocking_all_of(SignalSet::EMPTY.with(sigint));
        assert!(!signals.has_deliverable(main, blocked_main));
        assert!(signals.take_deliverable(main, blocked_main).is_none());
        signals.reset_for_exec();
        assert_eq!(signals.pending_count(), 1);
        assert!(signals.has_deliverable(worker, SigBlockMask::NONE));
        let selected = signals
            .take_deliverable(worker, SigBlockMask::NONE)
            .unwrap();
        assert_eq!((selected.0, selected.1), (sigint, Some(77)));
        assert_eq!(signals.pending_count(), 0);
    }
    #[test]
    fn installing_ignore_discards_process_and_thread_pending() {
        let task = key(41, 11);
        let signals = fresh::<u32>(task);
        let record = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(1).unwrap(),
            incarnation: 7,
        };
        let usr1 = Signal::from_number(10).unwrap();
        signals.enqueue(task, usr1, Some(41)).unwrap();
        signals.enqueue_thread(record, usr1, Some(42));
        signals
            .install_action(
                task,
                usr1,
                Action {
                    disposition: Disposition::Ignore,
                    ..Action::default()
                },
            )
            .unwrap();
        assert_eq!(signals.pending_set(record), SignalSet::EMPTY);
        signals.enqueue(task, usr1, Some(43)).unwrap();
        assert_eq!(
            signals
                .begin_timedwait(record, SignalSet::EMPTY.with(usr1))
                .ok(),
            Some((usr1, Some(43))),
            "blocked ignored signals remain waitable"
        );
    }

    #[test]
    fn recycled_record_cannot_consume_another_thread_incarnations_signal() {
        let signals = fresh::<u32>(key(41, 11));
        let old = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(1).unwrap(),
            incarnation: 7,
        };
        let replacement = carrick_sched_core::RecordRef {
            incarnation: 8,
            ..old
        };
        let usr1 = Signal::from_number(10).unwrap();
        signals.enqueue_thread(old, usr1, Some(41));
        assert_eq!(signals.pending_set(replacement), SignalSet::EMPTY);
        assert!(
            signals
                .begin_timedwait(replacement, SignalSet::EMPTY.with(usr1))
                .ok()
                .is_none()
        );
        assert_eq!(
            signals
                .begin_timedwait(old, SignalSet::EMPTY.with(usr1))
                .ok(),
            Some((usr1, Some(41)))
        );
    }

    #[test]
    fn discard_thread_pending_clears_private_signals_and_keeps_process_signals() {
        let leaver_control = carrick_el1_abi::ThreadControlSlot::new();
        let survivor_control = carrick_el1_abi::ThreadControlSlot::new();
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let leaver = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(1).unwrap(),
            incarnation: 1,
        };
        let survivor = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(2).unwrap(),
            incarnation: 1,
        };
        let leaver_custody = Arc::new(
            carrick_core::lifecycle::MemberControlCustody::retain(&leaver_control).unwrap(),
        );
        let survivor_custody = Arc::new(
            carrick_core::lifecycle::MemberControlCustody::retain(&survivor_control).unwrap(),
        );
        let leaver_proj = signals.project_member(
            leaver,
            carrick_el1_abi::NativePendingCustody::try_admit(leaver_custody.clone()).unwrap(),
            &Everywhere,
        );
        let _survivor_proj = signals.project_member(
            survivor,
            carrick_el1_abi::NativePendingCustody::try_admit(survivor_custody).unwrap(),
            &Everywhere,
        );
        assert_eq!(
            carrick_el1_abi::NativePendingCustody::try_admit(leaver_custody).err(),
            Some(carrick_el1_abi::NativePendingAlreadyAdmitted),
            "discard must reuse the existing NativePendingCustody without admitting a second writer"
        );
        let usr1 = Signal::from_number(10).unwrap();
        let usr2 = Signal::from_number(12).unwrap();
        signals.enqueue_thread(leaver, usr1, None);
        signals.enqueue_thread(survivor, Signal::ALRM, None);
        signals.enqueue(task, usr2, None).unwrap();
        signals.force_fault(leaver, Signal::SEGV, SigBlockMask::NONE, None);
        assert_eq!(
            leaver_control.pending().load().0,
            usr1.bit() | usr2.bit() | Signal::SEGV.bit()
        );
        assert_eq!(
            survivor_control.pending().load().0,
            Signal::ALRM.bit() | usr2.bit()
        );

        let (remaining, _) = signals.discard_thread_pending(leaver);
        assert_eq!(remaining, SignalSet::EMPTY.with(usr2));
        assert_eq!(signals.process_pending_set(), SignalSet::EMPTY.with(usr2));

        assert_eq!(leaver_control.pending().load().0, usr2.bit());
        assert_eq!(
            survivor_control.pending().load().0,
            Signal::ALRM.bit() | usr2.bit()
        );
        assert_eq!(signals.pending_set(leaver), SignalSet::EMPTY.with(usr2));
        assert_eq!(
            signals.pending_set(survivor),
            SignalSet::EMPTY.with(Signal::ALRM).with(usr2)
        );
        assert!(
            !signals
                .resources
                .lock()
                .forced_faults
                .iter()
                .any(|(record, _)| *record == leaver)
        );
        drop(leaver_proj);
        assert_eq!(leaver_control.pending().load().0, 0);
        let (remaining, _) = signals.discard_thread_pending(leaver);
        assert_eq!(remaining, SignalSet::EMPTY.with(usr2));
        assert_eq!(signals.process_pending_set(), SignalSet::EMPTY.with(usr2));
        assert!(
            !signals
                .resources
                .lock()
                .members
                .iter()
                .any(|member| member.record == leaver)
        );
    }

    /// #4350: the queue knows which members a signal reaches, so it is what
    /// reports that one of them has a wait the host holds.
    #[test]
    fn an_enqueue_owes_the_host_wait_of_exactly_the_members_it_reaches() {
        let controls = [
            carrick_el1_abi::ThreadControlSlot::new(),
            carrick_el1_abi::ThreadControlSlot::new(),
        ];
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let record = |raw| carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(raw).unwrap(),
            incarnation: 1,
        };
        let (running, reading) = (record(1), record(2));
        let _projections = [(running, &controls[0]), (reading, &controls[1])].map(|(tid, slot)| {
            signals.project_member(
                tid,
                carrick_el1_abi::NativePendingCustody::try_admit(Arc::new(
                    carrick_core::lifecycle::MemberControlCustody::retain(slot).unwrap(),
                ))
                .unwrap(),
                &Everywhere,
            )
        });
        let usr1 = Signal::from_number(10).unwrap();
        let usr2 = Signal::from_number(12).unwrap();
        let thread = |tid, signal| {
            signals
                .enqueue_thread_with_effects(tid, signal, None, false)
                .1
                .signal_host_wait
        };
        let process = |signal| {
            signals
                .enqueue_with_effects(task, signal, None, None, false)
                .unwrap()
                .1
                .signal_host_wait
        };
        assert!(!thread(reading, usr1), "the host holds no wait yet");

        controls[1].enrol_host_wait();
        assert!(thread(reading, usr1));
        assert!(!thread(running, usr1), "only its own member's wait");
        assert!(process(usr2), "every member sees a process signal");
        assert!(process(Signal::STOP), "a job-control signal is one too");

        controls[1].leave_host_wait();
        assert!(!process(Signal::from_number(15).unwrap()));
    }

    /// #4350: one caught process-directed signal ends one thread's wait.
    mod one_thread_takes_a_signal {
        use super::*;
        use carrick_el1_abi::{BlockedMask, ThreadControlSlot};
        use carrick_sched_core::RecordRef;
        use core::sync::atomic::AtomicBool;

        const FIRST: Signal = Signal::CHLD;
        const SECOND: Signal = Signal::ALRM;

        /// Threads the ring can reach, by record.
        struct Reach([AtomicBool; 4]);
        impl SignalReach for Reach {
            fn reaches(
                &self,
                record: RecordRef,
                _: &carrick_el1_abi::NativePendingCustody<'_>,
            ) -> bool {
                self.0[record.id.raw() as usize].load(Ordering::SeqCst)
            }
        }

        /// A process that catches `SIGCHLD` and `SIGALRM`. Its main thread has
        /// the highest record, so the order threads are stored in is not the
        /// order they are asked in.
        struct Group {
            signals: NativeProcessSignals<'static, u32>,
            controls: [&'static ThreadControlSlot; 3],
            records: [RecordRef; 3],
            projections: [Option<Arc<NativeSignalProjection<'static, u32>>>; 3],
            reach: &'static Reach,
        }
        const MAIN: usize = 0;
        const ELDER: usize = 1;
        const YOUNGER: usize = 2;

        impl Group {
            fn new() -> Self {
                let mut group = Self::with_no_thread();
                for thread in [MAIN, ELDER, YOUNGER] {
                    group.join(thread);
                }
                group
            }
            fn with_no_thread() -> Self {
                let task = key(41, 11);
                let signals = fresh::<u32>(task);
                for signal in [FIRST, SECOND] {
                    signals.install_action(task, signal, caught()).unwrap();
                }
                let reach: &Reach = Box::leak(Box::new(Reach(core::array::from_fn(|_| {
                    AtomicBool::new(true)
                }))));
                let controls: [&ThreadControlSlot; 3] =
                    core::array::from_fn(|_| &*Box::leak(Box::new(ThreadControlSlot::new())));
                let records = [3u32, 2, 1].map(|raw| RecordRef {
                    id: carrick_sched_core::RecordId::from_raw(raw).unwrap(),
                    incarnation: 1,
                });
                Self {
                    signals,
                    controls,
                    records,
                    projections: [const { None }; 3],
                    reach,
                }
            }
            fn join(&mut self, thread: usize) {
                let control: &'static ThreadControlSlot = self.controls[thread];
                let custody =
                    carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
                self.projections[thread] = Some(self.signals.project_member(
                    self.records[thread],
                    carrick_el1_abi::NativePendingCustody::try_admit(Arc::new(custody)).unwrap(),
                    self.reach,
                ));
            }
            fn block(&self, thread: usize, signals: u64) {
                self.controls[thread].init_blocked(BlockedMask(signals));
            }
            /// Whether the signal owes a wait the host holds.
            fn kill(&self, signal: Signal, info: u32, named: Option<usize>) -> bool {
                let first = named.map(|thread| self.records[thread]);
                self.signals
                    .enqueue_with_effects(self.signals.key(), signal, Some(info), first, false)
                    .unwrap()
                    .1
                    .signal_host_wait
            }
            /// The threads whose wait `signal` ends, asked in the order given.
            fn woken<const N: usize>(&self, order: [usize; N]) -> Vec<usize> {
                let mut woken: Vec<_> = order
                    .into_iter()
                    .filter(|thread| {
                        self.signals.has_deliverable(
                            self.records[*thread],
                            self.controls[*thread].blocked_mask(),
                        )
                    })
                    .collect();
                woken.sort_unstable();
                woken
            }
            /// The threads whose published word shows `signal`.
            fn shown(&self, signal: Signal) -> Vec<usize> {
                (0..3)
                    .filter(|thread| self.controls[*thread].pending().load().0 & signal.bit() != 0)
                    .collect()
            }
            fn take(&self, thread: usize) -> Option<(Signal, Option<u32>)> {
                self.signals
                    .take_deliverable(self.records[thread], self.controls[thread].blocked_mask())
                    .map(|(signal, info, _)| (signal, info))
            }
        }

        #[test]
        fn the_main_thread_if_it_can_and_nobody_else() {
            let group = Group::new();
            group.kill(FIRST, 1, None);
            assert_eq!(group.shown(FIRST), [MAIN]);
            assert_eq!(group.woken([YOUNGER, ELDER, MAIN]), [MAIN]);
            for sibling in [ELDER, YOUNGER] {
                assert_eq!(group.take(sibling), None);
                assert!(
                    !group
                        .signals
                        .has_return_work(group.records[sibling], SigBlockMask::NONE)
                );
            }
            assert_eq!(group.take(MAIN), Some((FIRST, Some(1))));
            assert_eq!(group.controls[MAIN].given_signals().0, 0);
        }

        #[test]
        fn the_oldest_sibling_when_the_main_thread_blocks_it() {
            let group = Group::new();
            group.block(MAIN, FIRST.bit());
            group.kill(FIRST, 1, None);
            assert_eq!(group.shown(FIRST), [ELDER]);
            assert_eq!(group.woken([YOUNGER, MAIN, ELDER]), [ELDER]);
            assert_eq!(
                group.signals.pending_set(group.records[MAIN]),
                SignalSet::EMPTY.with(FIRST),
                "sigpending() in every thread still shows a process signal"
            );
        }

        #[test]
        fn the_named_thread_before_the_main_one() {
            let group = Group::new();
            group.kill(FIRST, 1, Some(YOUNGER));
            assert_eq!(group.woken([MAIN, ELDER, YOUNGER]), [YOUNGER]);
            assert_eq!(group.take(YOUNGER), Some((FIRST, Some(1))));

            group.block(YOUNGER, FIRST.bit());
            group.kill(FIRST, 2, Some(YOUNGER));
            assert_eq!(group.woken([YOUNGER, ELDER, MAIN]), [MAIN]);
        }

        /// The main thread is out of the ring's reach, so it could not act on
        /// the signal before it comes back.
        #[test]
        fn a_thread_the_ring_can_reach() {
            let group = Group::new();
            let main_record = group.records[MAIN].id.raw() as usize;
            group.reach.0[main_record].store(false, Ordering::SeqCst);
            group.kill(FIRST, 1, None);
            assert_eq!(group.woken([MAIN, YOUNGER, ELDER]), [ELDER]);
            assert_eq!(group.take(ELDER), Some((FIRST, Some(1))));
        }

        #[test]
        fn a_thread_that_holds_no_other_signal() {
            let group = Group::new();
            group.kill(FIRST, 1, None);
            group.kill(SECOND, 2, None);
            assert_eq!(group.shown(FIRST), [MAIN]);
            assert_eq!(group.shown(SECOND), [ELDER]);
        }

        #[test]
        fn the_first_to_unblock_it_when_nobody_could() {
            let group = Group::new();
            for thread in [MAIN, ELDER, YOUNGER] {
                group.block(thread, FIRST.bit());
            }
            group.kill(FIRST, 1, None);
            assert_eq!(group.shown(FIRST), [MAIN, ELDER, YOUNGER]);
            assert!(group.woken([MAIN, ELDER, YOUNGER]).is_empty());
            for thread in [YOUNGER, MAIN] {
                group.block(thread, 0);
            }
            assert_eq!(
                group.woken([YOUNGER, MAIN, ELDER]),
                [YOUNGER],
                "the first to ask owns it"
            );
            assert_eq!(group.shown(FIRST), [YOUNGER]);
        }

        #[test]
        fn a_thread_that_blocks_it_first_hands_it_on() {
            let group = Group::new();
            group.kill(FIRST, 1, None);
            assert!(!group.controls[MAIN].owes_signal_hand_on());
            group.block(MAIN, FIRST.bit());
            assert!(group.controls[MAIN].owes_signal_hand_on());
            assert!(group.signals.hand_on_blocked().is_some());
            assert!(!group.controls[MAIN].owes_signal_hand_on());
            assert_eq!(group.woken([MAIN, YOUNGER, ELDER]), [ELDER]);

            // With nobody left to take it, it waits for whoever unblocks it.
            for thread in [ELDER, YOUNGER] {
                group.block(thread, FIRST.bit());
            }
            assert_eq!(group.signals.hand_on_blocked(), None);
            assert_eq!(group.shown(FIRST), [MAIN, ELDER, YOUNGER]);
            assert!((0..3).all(|thread| !group.controls[thread].owes_signal_hand_on()));
            group.block(MAIN, 0);
            assert_eq!(group.take(MAIN), Some((FIRST, Some(1))));
        }

        #[test]
        fn a_thread_that_exits_first_hands_it_on() {
            let mut group = Group::new();
            group.kill(FIRST, 1, None);
            let leaver = group.projections[MAIN].take().unwrap();
            let _ = group.signals.member_left(group.records[MAIN]);
            drop(leaver);
            let (remaining, _) = group.signals.discard_thread_pending(group.records[MAIN]);
            assert_eq!(remaining, SignalSet::EMPTY.with(FIRST));
            assert_eq!(group.woken([YOUNGER, ELDER, MAIN]), [ELDER]);
            assert_eq!(group.take(ELDER), Some((FIRST, Some(1))));
        }

        /// One thread has nothing to choose, so its signals stay open. The
        /// second thread brings the choice, and the older one keeps them.
        #[test]
        fn the_only_thread_and_then_the_older_of_two() {
            let mut group = Group::with_no_thread();
            group.join(MAIN);
            group.kill(FIRST, 1, None);
            assert_eq!(group.woken([MAIN]), [MAIN]);
            assert_eq!(group.controls[MAIN].given_signals().0, 0);
            group.join(YOUNGER);
            assert_eq!(group.shown(FIRST), [MAIN]);
            assert_eq!(group.controls[MAIN].given_signals().0, FIRST.bit());
            assert_eq!(group.take(MAIN), Some((FIRST, Some(1))));
        }

        /// With nobody to hand it to, the signal is everyone's again.
        #[test]
        fn a_thread_that_exits_leaves_it_open_when_nobody_can_take_it() {
            let mut group = Group::new();
            group.kill(FIRST, 1, None);
            group.block(ELDER, FIRST.bit());
            group.block(YOUNGER, FIRST.bit());
            assert_eq!(group.shown(FIRST), [MAIN]);
            let leaver = group.projections[MAIN].take().unwrap();
            let _ = group.signals.member_left(group.records[MAIN]);
            drop(leaver);
            let _ = group.signals.discard_thread_pending(group.records[MAIN]);
            for thread in [ELDER, YOUNGER] {
                assert_eq!(group.controls[thread].pending().load().0, FIRST.bit());
            }
            group.block(YOUNGER, 0);
            assert_eq!(group.woken([ELDER, YOUNGER, MAIN]), [YOUNGER]);
        }

        /// A thread in `rt_sigtimedwait` can take what it waits for although it
        /// blocks it, so it is asked in its turn like any other.
        #[test]
        fn a_thread_that_waits_for_it() {
            let group = Group::new();
            let set = SignalSet::EMPTY.with(FIRST);
            group.block(MAIN, FIRST.bit());
            let Err(main_waits) = group.signals.begin_timedwait(group.records[MAIN], set) else {
                panic!("nothing is queued")
            };
            let Err(elder_waits) = group.signals.begin_timedwait(group.records[ELDER], set) else {
                panic!("nothing is queued")
            };
            let awaited =
                |thread: usize, wait| group.signals.take_awaited(group.records[thread], wait);
            group.kill(FIRST, 1, None);
            assert!(group.woken([YOUNGER, ELDER, MAIN]).is_empty());
            assert!(awaited(ELDER, &elder_waits).is_none(), "it is main's");
            assert_eq!(awaited(MAIN, &main_waits), Some((FIRST, Some(1))));
        }

        /// A wait that ends without its signal hands it on, and a wait that
        /// starts later finds a signal nobody has taken yet.
        #[test]
        fn a_thread_whose_wait_ends_first_hands_it_on() {
            let group = Group::new();
            let set = SignalSet::EMPTY.with(FIRST);
            for thread in [MAIN, YOUNGER] {
                group.block(thread, FIRST.bit());
            }
            let Err(main_waits) = group.signals.begin_timedwait(group.records[MAIN], set) else {
                panic!("nothing is queued")
            };
            group.kill(FIRST, 1, None);
            assert_eq!(group.shown(FIRST), [MAIN], "it waits for it");
            drop(main_waits);
            assert!(group.controls[MAIN].owes_signal_hand_on());
            assert!(group.signals.hand_on_blocked().is_some());
            assert_eq!(group.woken([YOUNGER, ELDER, MAIN]), [ELDER]);
            // The elder has not taken it when the younger starts to wait.
            let Ok(taken) = group.signals.begin_timedwait(group.records[YOUNGER], set) else {
                panic!("it is queued, whoever was given it")
            };
            assert_eq!(taken, (FIRST, Some(1)));
            assert!(group.woken([YOUNGER, ELDER, MAIN]).is_empty());
        }

        #[test]
        fn a_thread_that_blocks_it_hands_it_to_one_that_waits() {
            let group = Group::new();
            let set = SignalSet::EMPTY.with(FIRST);
            for thread in [MAIN, YOUNGER] {
                group.block(thread, FIRST.bit());
            }
            let Err(waits) = group.signals.begin_timedwait(group.records[YOUNGER], set) else {
                panic!("nothing is queued")
            };
            group.kill(FIRST, 1, None);
            assert_eq!(group.woken([YOUNGER, ELDER, MAIN]), [ELDER]);
            group.block(ELDER, FIRST.bit());
            assert!(
                group.signals.hand_on_blocked().is_some(),
                "its wake is owed"
            );
            assert_eq!(
                group.signals.take_awaited(group.records[YOUNGER], &waits),
                Some((FIRST, Some(1)))
            );
        }

        #[test]
        fn an_exec_gives_every_signal_to_its_survivor() {
            let group = Group::new();
            group.kill(SECOND, 1, None);
            group
                .signals
                .reset_for_exec_survivor(group.records[YOUNGER]);
            // The new image has no handlers: the default action ends it.
            assert_eq!(group.take(YOUNGER), Some((SECOND, Some(1))));
        }

        /// The doorbell is for the wait the signal ends, not for any other.
        #[test]
        fn a_thread_whose_host_wait_it_ends() {
            let mut group = Group::new();
            group.controls[ELDER].enrol_host_wait();
            assert!(!group.kill(FIRST, 1, None), "the main thread takes it");
            let leaver = group.projections[MAIN].take().unwrap();
            let _ = group.signals.member_left(group.records[MAIN]);
            drop(leaver);
            let (_, owed) = group.signals.discard_thread_pending(group.records[MAIN]);
            assert!(owed.signal_host_wait, "now it ends the elder's wait");
            assert_eq!(group.woken([YOUNGER, ELDER, MAIN]), [ELDER]);
        }

        /// Each queued instance of a real-time signal keeps its place, and a
        /// taken one leaves the next for whoever may take it then.
        #[test]
        fn real_time_instances_in_order() {
            let rt = Signal::from_number(34).unwrap();
            let group = Group::new();
            group
                .signals
                .install_action(group.signals.key(), rt, caught())
                .unwrap();
            group.kill(rt, 1, None);
            group.kill(rt, 2, None);
            assert_eq!(group.take(MAIN), Some((rt, Some(1))));
            // Its handler runs with the signal blocked.
            group.block(MAIN, rt.bit());
            assert!(group.signals.hand_on_blocked().is_some());
            assert_eq!(group.take(ELDER), Some((rt, Some(2))));
        }

        /// A signal no handler takes acts on the whole process.
        #[test]
        fn a_default_action_is_every_threads() {
            let group = Group::new();
            group.kill(Signal::PIPE, 1, None);
            assert_eq!(group.shown(Signal::PIPE), [MAIN, ELDER, YOUNGER]);
            assert_eq!(group.woken([MAIN, ELDER, YOUNGER]), [MAIN, ELDER, YOUNGER]);
        }

        /// The queue publishes its choice and then reads the mask again; the
        /// thread stores its mask and then reads the choice. One of them sees
        /// the other, whichever order they run in.
        #[test]
        fn a_mask_that_changes_during_the_choice_is_seen() {
            for _ in 0..2_000 {
                let group = Group::new();
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        group.block(MAIN, FIRST.bit());
                        if group.controls[MAIN].owes_signal_hand_on() {
                            let _ = group.signals.hand_on_blocked();
                        }
                    });
                    group.kill(FIRST, 1, None);
                });
                assert_eq!(group.shown(FIRST), [ELDER]);
            }
        }
    }

    #[test]
    fn default_stop_remains_pending_until_the_job_control_owner_can_stop() {
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let record = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(1).unwrap(),
            incarnation: 1,
        };
        for number in [19, 20, 21, 22] {
            let stop = Signal::from_number(number).unwrap();
            signals.enqueue(task, stop, None).unwrap();
            // wait4, sigsuspend and sigtimedwait use this same interruption
            // predicate: an unowned default stop must leave each wait parked.
            assert!(!signals.has_deliverable(record, SigBlockMask::NONE));
        }
        assert!(
            signals
                .take_deliverable(record, SigBlockMask::NONE)
                .is_none()
        );
        assert!(signals.pending_set(record).contains(Signal::STOP));
        signals.enqueue(task, Signal::KILL, None).unwrap();
        assert_eq!(
            signals
                .take_deliverable(record, SigBlockMask::NONE)
                .unwrap()
                .0,
            Signal::KILL
        );
        assert!(signals.pending_set(record).contains(Signal::STOP));
    }

    #[test]
    fn reset_hand_is_committed_with_selected_action_snapshot() {
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let caught = Action {
            disposition: Disposition::Handler(HandlerAddress(0x400000)),
            flags: carrick_signal_core::policy::ActionFlags {
                reset_hand: true,
                ..Default::default()
            },
            ..Action::default()
        };
        let usr1 = Signal::from_number(10).unwrap();
        signals.install_action(task, usr1, caught).unwrap();
        signals.enqueue(task, usr1, None).unwrap();
        let (_, _, snapshot) = signals
            .take_deliverable(
                carrick_sched_core::RecordRef {
                    id: carrick_sched_core::RecordId::from_raw(1).unwrap(),
                    incarnation: 1,
                },
                SigBlockMask::NONE,
            )
            .unwrap();
        assert_eq!(snapshot, caught);
        assert_eq!(signals.action(usr1).disposition, Disposition::Default);
    }

    #[test]
    fn blocked_or_ignored_synchronous_segv_forces_default() {
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let caught = Action {
            disposition: Disposition::Handler(HandlerAddress(0x400000)),
            ..Action::default()
        };
        signals.install_action(task, Signal::SEGV, caught).unwrap();
        let blocked = SigBlockMask::blocking_all_of(SignalSet::EMPTY.with(Signal::SEGV));
        assert_eq!(
            signals.forced_action(Signal::SEGV, blocked).disposition,
            Disposition::Default
        );
        signals
            .install_action(
                task,
                Signal::SEGV,
                Action {
                    disposition: Disposition::Ignore,
                    ..Action::default()
                },
            )
            .unwrap();
        assert_eq!(
            signals
                .forced_action(Signal::SEGV, SigBlockMask::NONE)
                .disposition,
            Disposition::Default
        );
    }

    #[test]
    fn forced_bus_is_thread_exact_and_cannot_be_blocked_or_ignored() {
        let task = key(41, 11);
        let signals = fresh::<u32>(task);
        let record = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(1).unwrap(),
            incarnation: 1,
        };
        let other = carrick_sched_core::RecordRef {
            incarnation: 2,
            ..record
        };
        let blocked = SigBlockMask::blocking_all_of(SignalSet::EMPTY.with(Signal::BUS));
        signals
            .install_action(
                task,
                Signal::BUS,
                Action {
                    disposition: Disposition::Ignore,
                    ..Action::default()
                },
            )
            .unwrap();
        signals.force_fault(record, Signal::BUS, blocked, Some(42));
        assert!(signals.take_deliverable(other, blocked).is_none());
        let (signal, info, action) = signals.take_deliverable(record, blocked).unwrap();
        assert_eq!(signal, Signal::BUS);
        assert_eq!(info, Some(42));
        assert_eq!(action.disposition, Disposition::Default);
        assert!(signals.take_deliverable(record, blocked).is_none());
    }

    #[test]
    fn retained_exit_handle_reads_later_action_and_actual_control_mask() {
        let key = key(41, 11);
        let signals = fresh::<()>(key);
        let control = Arc::new(carrick_el1_abi::ThreadControlSlot::new());
        let retained = signals.exit_source(control.clone());
        signals
            .install_action(
                key,
                Signal::CHLD,
                Action {
                    disposition: Disposition::Handler(HandlerAddress(0x400000)),
                    ..Action::default()
                },
            )
            .unwrap();
        control.init_blocked(carrick_el1_abi::BlockedMask(Signal::CHLD.bit()));
        assert_eq!(
            retained.exit_signal_state(LinuxSignal::SIGCHLD),
            ExitSignalState {
                disposition: ExitSignalDisposition::Caught,
                default_disposition: DefaultSignalDisposition::Ignore,
                blocked: true
            }
        );
    }
    #[test]
    fn fork_copies_actions_without_pending_or_parent_mutation_aliases() {
        let parent_key = key(41, 11);
        let child_key = key(42, 12);
        let parent = fresh::<u32>(parent_key);
        let caught = Action {
            disposition: Disposition::Handler(HandlerAddress(0x400000)),
            ..Action::default()
        };
        parent
            .install_action(parent_key, Signal::CHLD, caught)
            .unwrap();
        parent.enqueue(parent_key, Signal::CHLD, Some(7)).unwrap();
        let child = parent
            .for_fork(child_key)
            .unwrap()
            .admit(alloc::boxed::Box::leak(alloc::boxed::Box::new(
                ThreadLifecyclePage::new(),
            )));
        assert_eq!(child.action(Signal::CHLD), caught);
        assert_eq!(child.pending_count(), 0);
        assert_eq!(parent.pending_count(), 1);
        parent
            .install_action(
                parent_key,
                Signal::CHLD,
                Action {
                    disposition: Disposition::Ignore,
                    ..Action::default()
                },
            )
            .unwrap();
        assert_eq!(child.action(Signal::CHLD), caught);
        assert!(child.enqueue(parent_key, Signal::CHLD, None).is_err());
        assert_eq!(
            child.install_action(parent_key, Signal::CHLD, Action::default()),
            Err(SignalActionError::Stale)
        );
        child.enqueue(child_key, Signal::CHLD, None).unwrap();
        assert_eq!(child.pending_count(), 1);
        assert_eq!(
            parent.pending_count(),
            0,
            "SIG_IGN discards only parent's pending queue"
        );
    }

    #[test]
    fn child_policy_reads_default_explicit_ignore_no_child_wait_and_blocked_caught() {
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let control = Arc::new(carrick_el1_abi::ThreadControlSlot::new());
        let retained = signals.exit_source(control.clone());
        assert!(!signals.autoreaps_children());
        assert!(
            !retained
                .exit_signal_state(LinuxSignal::SIGCHLD)
                .needs_notification()
        );
        control.init_blocked(carrick_el1_abi::BlockedMask(Signal::CHLD.bit()));
        assert!(
            retained
                .exit_signal_state(LinuxSignal::SIGCHLD)
                .needs_notification()
        );
        signals
            .install_action(
                task,
                Signal::CHLD,
                Action {
                    disposition: Disposition::Ignore,
                    ..Action::default()
                },
            )
            .unwrap();
        assert!(signals.autoreaps_children());
        assert!(
            !retained
                .exit_signal_state(LinuxSignal::SIGCHLD)
                .needs_notification()
        );
        let mut no_child_wait = Action::default();
        no_child_wait.flags.no_child_wait = true;
        signals
            .install_action(task, Signal::CHLD, no_child_wait)
            .unwrap();
        assert!(signals.autoreaps_children());
        control.init_blocked(carrick_el1_abi::BlockedMask(0));
        let caught = Action {
            disposition: Disposition::Handler(HandlerAddress(0x400000)),
            ..no_child_wait
        };
        signals.install_action(task, Signal::CHLD, caught).unwrap();
        assert!(signals.autoreaps_children());
        assert!(
            retained
                .exit_signal_state(LinuxSignal::SIGCHLD)
                .needs_notification()
        );
        signals
            .install_action(
                task,
                Signal::CHLD,
                Action {
                    disposition: caught.disposition,
                    ..Action::default()
                },
            )
            .unwrap();
        assert!(!signals.autoreaps_children());
        assert_eq!(
            signals.install_action(task, Signal::KILL, Action::default()),
            Err(SignalActionError::Action(ActionError::Uncatchable))
        );
    }

    fn admit_member<'a>(
        signals: &NativeProcessSignals<'a, ()>,
        control: &'a carrick_el1_abi::ThreadControlSlot,
        raw: u32,
    ) -> (
        carrick_sched_core::RecordRef,
        Arc<NativeSignalProjection<'a, ()>>,
    ) {
        let record = carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(raw).unwrap(),
            incarnation: 1,
        };
        let projection = signals.project_member(
            record,
            carrick_el1_abi::NativePendingCustody::try_admit(Arc::new(
                carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap(),
            ))
            .unwrap(),
            &Everywhere,
        );
        (record, projection)
    }

    #[test]
    fn default_stop_parks_the_group_in_ring_and_sigcont_resumes_it() {
        let sigstop = LinuxSignal::for_signal_number(19).unwrap();
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let control = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (rec, _proj) = admit_member(&signals, control, 1);
        assert_eq!(
            signals.set_job_reach(JobReach::Ring),
            JobEffects {
                sync_non_interrupting: true,
                ..JobEffects::NONE
            }
        );
        assert!(!control.job_stop().is_owed());

        let (_, t0) = signals
            .enqueue_with_effects(task, Signal::STOP, None, None, false)
            .unwrap();
        assert!(t0.owner_doorbell);
        assert!(control.job_stop().wants_checkpoint());
        assert!(signals.stop_wanted(rec, SigBlockMask::NONE, false));

        let ticket = match signals.take_checkpoint_delivery(rec, SigBlockMask::NONE, false) {
            Some(CheckpointDelivery::Stop(t)) => t,
            _ => panic!("expected CheckpointDelivery::Stop under JobReach::Ring"),
        };
        let (begin, t1) = signals.begin_stop(ticket, false);
        let epoch = match begin {
            BeginStopOutcome::Started(e) => e,
            other => panic!("expected Started, got {other:?}"),
        };
        assert_eq!(
            signals.job_phase(),
            JobPhase::Stopping {
                signal: sigstop,
                epoch
            }
        );
        assert_eq!(
            control.job_stop(),
            carrick_el1_abi::JobStopWord::owed(epoch.raw())
        );
        assert!(t1.reach_members);

        let (parked, t4) = signals.park_member_for_stop(rec, epoch);
        assert_eq!(parked, ParkStopOutcome::Parked(epoch));
        assert_eq!(control.job_stop(), carrick_el1_abi::JobStopWord::CLEAR);
        assert_eq!(
            signals.job_phase(),
            JobPhase::Stopped {
                signal: sigstop,
                epoch
            }
        );
        assert_eq!(
            t4.notify_parent,
            Some(carrick_sched_core::process::job_control::ChildJobNotification::Stopped(sigstop))
        );
        assert_eq!(
            signals.wait_job_event(true, false, false),
            Some(JobReport::Stopped(sigstop))
        );
        assert_eq!(
            signals.wait_job_event(true, false, true),
            Some(JobReport::Stopped(sigstop))
        );
        assert_eq!(signals.wait_job_event(true, false, true), None);

        let (_, cont) = signals
            .enqueue_with_effects(task, Signal::CONT, None, None, false)
            .unwrap();
        assert!(cont.wake_job_channel);
        assert_eq!(
            cont.notify_parent,
            Some(carrick_sched_core::process::job_control::ChildJobNotification::Continued)
        );
        assert_eq!(signals.job_phase(), JobPhase::Running);
        assert_eq!(
            signals.unpark_stop_decision(rec, epoch, false),
            UnparkDecision::Leave
        );
        assert_eq!(
            signals.wait_job_event(false, true, true),
            Some(JobReport::Continued)
        );
    }

    #[test]
    fn deferred_reach_keeps_the_stop_pending() {
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let control = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (rec, _proj) = admit_member(&signals, control, 1);
        assert_eq!(signals.job_reach(), JobReach::Deferred);

        let (_, effects) = signals
            .enqueue_with_effects(task, Signal::STOP, None, None, false)
            .unwrap();
        assert!(
            effects.stop_deferred_unreachable
                && !effects.wake_job_channel
                && !effects.reach_members
                && !effects.owner_doorbell
                && !effects.sync_non_interrupting
                && !effects.clear_wanted_words
                && effects.notify_parent.is_none(),
            "Deferred T0 must ring nothing: {effects:?}"
        );
        assert!(!control.job_stop().is_owed());
        assert!(!signals.stop_wanted(rec, SigBlockMask::NONE, false));
        assert!(
            signals
                .take_checkpoint_delivery(rec, SigBlockMask::NONE, false)
                .is_none(),
            "Deferred reach must keep default stop pending"
        );
        assert_eq!(signals.pending_count(), 1);
    }

    #[test]
    fn two_live_threads_t4_waits_for_all_and_t8_completes_stop() {
        let sigstop = LinuxSignal::for_signal_number(19).unwrap();
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let c1 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let c2 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (r1, _p1) = admit_member(&signals, c1, 1);
        let (r2, _p2) = admit_member(&signals, c2, 2);
        let _ = signals.set_job_reach(JobReach::Ring);

        let _ = signals
            .enqueue_with_effects(task, Signal::STOP, None, None, false)
            .unwrap();
        let ticket = match signals.take_checkpoint_delivery(r1, SigBlockMask::NONE, false) {
            Some(CheckpointDelivery::Stop(t)) => t,
            _ => panic!("expected Stop ticket"),
        };
        let (BeginStopOutcome::Started(epoch), _) = signals.begin_stop(ticket, false) else {
            panic!("expected Started");
        };
        assert_eq!(
            c2.job_stop(),
            carrick_el1_abi::JobStopWord::owed(epoch.raw())
        );
        let (park1, t4_early) = signals.park_member_for_stop(r1, epoch);
        assert_eq!(park1, ParkStopOutcome::Parked(epoch));
        assert_eq!(t4_early.notify_parent, None, "T4 must wait for r2");
        assert_eq!(
            signals.job_phase(),
            JobPhase::Stopping {
                signal: sigstop,
                epoch
            }
        );
        assert_eq!(signals.wait_job_event(true, false, false), None);

        // r2 exits raw before parking -> T8 finishes T4.
        let t8 = signals.member_left(r2);
        assert_eq!(
            t8.notify_parent,
            Some(carrick_sched_core::process::job_control::ChildJobNotification::Stopped(sigstop))
        );
        assert_eq!(
            signals.job_phase(),
            JobPhase::Stopped {
                signal: sigstop,
                epoch
            }
        );
        assert_eq!(
            signals.wait_job_event(true, false, true),
            Some(JobReport::Stopped(sigstop))
        );
    }

    #[test]
    fn exec_while_sibling_stopped_runs_t7x_and_exec_committed() {
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let c1 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let c2 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (r1, _p1) = admit_member(&signals, c1, 1);
        let (r2, _p2) = admit_member(&signals, c2, 2);
        let _ = signals.set_job_reach(JobReach::Ring);

        let _ = signals
            .enqueue_with_effects(task, Signal::STOP, None, None, false)
            .unwrap();
        let Some(CheckpointDelivery::Stop(ticket)) =
            signals.take_checkpoint_delivery(r1, SigBlockMask::NONE, false)
        else {
            panic!("expected Stop ticket");
        };
        let (BeginStopOutcome::Started(epoch), _) = signals.begin_stop(ticket, false) else {
            panic!("expected Started");
        };
        assert_eq!(
            c2.job_stop(),
            carrick_el1_abi::JobStopWord::owed(epoch.raw())
        );
        let _ = signals.park_member_for_stop(r2, epoch);
        let t7x = signals.begin_closing_exec(r1);
        assert!(t7x.wake_job_channel);
        assert_eq!(t7x.notify_parent, None);
        assert_eq!(
            signals.unpark_stop_decision(r2, epoch, true),
            UnparkDecision::Retire
        );
        signals.reset_for_exec_survivor(r1);
        assert_eq!(
            signals.job_phase(),
            JobPhase::Stopping {
                signal: LinuxSignal::for_signal_number(19).unwrap(),
                epoch
            }
        );
        assert!(
            signals.stop_wanted(r1, SigBlockMask::NONE, false),
            "T10 keeps the active stop owed on the exec survivor"
        );
        assert_eq!(signals.wait_job_event(true, true, true), None);
    }

    #[test]
    fn group_stop_then_sigkill_retires_with_no_wcontinued() {
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let control = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (rec, _proj) = admit_member(&signals, control, 1);
        let _ = signals.set_job_reach(JobReach::Ring);

        let _ = signals
            .enqueue_with_effects(task, Signal::STOP, None, None, false)
            .unwrap();
        let Some(CheckpointDelivery::Stop(ticket)) =
            signals.take_checkpoint_delivery(rec, SigBlockMask::NONE, false)
        else {
            panic!("expected Stop ticket");
        };
        let (BeginStopOutcome::Started(epoch), _) = signals.begin_stop(ticket, false) else {
            panic!("expected Started");
        };
        let _ = signals.park_member_for_stop(rec, epoch);
        let _ = signals.wait_job_event(true, false, true);

        let (_, kill_eff) = signals
            .enqueue_with_effects(task, Signal::KILL, None, None, false)
            .unwrap();
        assert!(kill_eff.wake_job_channel);
        assert_eq!(kill_eff.notify_parent, None);
        assert_eq!(
            signals.unpark_stop_decision(rec, epoch, false),
            UnparkDecision::Leave
        );
        let _ = signals.begin_closing_exit();
        assert_eq!(signals.job_phase(), JobPhase::Terminal);
        assert_eq!(
            signals.unpark_stop_decision(rec, epoch, false),
            UnparkDecision::Retire
        );
        assert_eq!(signals.wait_job_event(false, true, true), None);
    }

    #[test]
    fn default_sigcont_skipped_at_ring_checkpoint_so_restored_mask_delivers_usr1() {
        let usr1 = Signal::from_number(10).unwrap();
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let control = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (rec, _proj) = admit_member(&signals, control, 1);
        let _ = signals.set_job_reach(JobReach::Ring);

        let _ = signals
            .enqueue_with_effects(task, usr1, None, None, false)
            .unwrap();
        let _ = signals
            .enqueue_with_effects(task, Signal::CONT, None, None, false)
            .unwrap();
        let temp_mask = SigBlockMask::blocking_all_of(SignalSet::EMPTY.with(usr1));
        assert!(
            !signals.has_deliverable_with_init(rec, temp_mask, false),
            "default SIGCONT must not interrupt a Ring wait"
        );
        assert!(
            signals
                .take_checkpoint_delivery_with_restore(
                    rec,
                    temp_mask,
                    Some(SigBlockMask::NONE),
                    false
                )
                .is_none(),
            "default SIGCONT must be skipped under temp mask so caller restores orig mask"
        );
        assert!(matches!(
            signals.take_checkpoint_delivery(rec, SigBlockMask::NONE, false),
            Some(CheckpointDelivery::Signal(s, _, _, false)) if s == usr1
        ));
    }

    #[test]
    fn sigsuspend_restore_prefers_lower_signal_when_both_unblocked_in_orig() {
        let usr1 = Signal::from_number(10).unwrap();
        let usr2 = Signal::from_number(12).unwrap();
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let control = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (rec, _proj) = admit_member(&signals, control, 1);
        let _ = signals.set_job_reach(JobReach::Ring);

        let _ = signals
            .enqueue_with_effects(task, usr1, None, None, false)
            .unwrap();
        let _ = signals
            .enqueue_with_effects(task, usr2, None, None, false)
            .unwrap();
        let temp_mask = SigBlockMask::blocking_all_of(SignalSet::EMPTY.with(usr1));
        let (first, used_saved) = signals
            .take_checkpoint_delivery_with_restore(rec, temp_mask, Some(SigBlockMask::NONE), false)
            .unwrap();
        assert!(
            used_saved,
            "must switch to orig mask to deliver SIGUSR1 before SIGUSR2"
        );
        assert!(matches!(first, CheckpointDelivery::Signal(s, _, _, false) if s == usr1));
        let second = signals
            .take_checkpoint_delivery(rec, SigBlockMask::NONE, false)
            .unwrap();
        assert!(matches!(second, CheckpointDelivery::Signal(s, _, _, false) if s == usr2));
    }

    #[test]
    fn late_thread_after_exec_owes_stop_and_prevents_early_cld_stopped() {
        let sigstop = LinuxSignal::for_signal_number(19).unwrap();
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let c1 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let c2 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (r1, _p1) = admit_member(&signals, c1, 1);
        let _ = signals.set_job_reach(JobReach::Ring);

        // Exec leaves `job_control.members` populated with `[leader]`.
        signals.reset_for_exec_survivor(r1);
        // Late thread born while `Running` must still join the next group stop.
        let (r2, _p2) = admit_member(&signals, c2, 2);

        let _ = signals
            .enqueue_with_effects(task, Signal::STOP, None, None, false)
            .unwrap();
        let Some(CheckpointDelivery::Stop(ticket)) =
            signals.take_checkpoint_delivery(r1, SigBlockMask::NONE, false)
        else {
            panic!("expected Stop ticket on leader");
        };
        let (BeginStopOutcome::Started(epoch), _) = signals.begin_stop(ticket, false) else {
            panic!("expected Started");
        };
        assert_eq!(
            c2.job_stop(),
            carrick_el1_abi::JobStopWord::owed(epoch.raw()),
            "post-exec late thread must owe the group stop"
        );
        let (park1, t4_early) = signals.park_member_for_stop(r1, epoch);
        assert_eq!(park1, ParkStopOutcome::Parked(epoch));
        assert_eq!(
            t4_early.notify_parent, None,
            "CLD_STOPPED must wait for post-exec late thread"
        );
        assert_eq!(
            signals.job_phase(),
            JobPhase::Stopping {
                signal: sigstop,
                epoch
            }
        );
        assert_eq!(signals.wait_job_event(true, false, false), None);

        let (park2, t4_late) = signals.park_member_for_stop(r2, epoch);
        assert_eq!(park2, ParkStopOutcome::Parked(epoch));
        assert_eq!(
            t4_late.notify_parent,
            Some(carrick_sched_core::process::job_control::ChildJobNotification::Stopped(sigstop))
        );
        assert_eq!(
            signals.wait_job_event(true, false, true),
            Some(JobReport::Stopped(sigstop))
        );
        assert_eq!(signals.wait_job_event(true, false, true), None);
    }

    #[test]
    fn late_thread_after_exec_dequeues_stop_and_parks() {
        let sigstop = LinuxSignal::for_signal_number(19).unwrap();
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let c1 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let c2 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (r1, _p1) = admit_member(&signals, c1, 1);
        let _ = signals.set_job_reach(JobReach::Ring);

        signals.reset_for_exec_survivor(r1);
        let (r2, _p2) = admit_member(&signals, c2, 2);

        let _ = signals
            .enqueue_with_effects(task, Signal::STOP, None, None, false)
            .unwrap();
        let Some(CheckpointDelivery::Stop(ticket)) =
            signals.take_checkpoint_delivery(r2, SigBlockMask::NONE, false)
        else {
            panic!("expected Stop ticket on late thread");
        };
        let (BeginStopOutcome::Started(epoch), _) = signals.begin_stop(ticket, false) else {
            panic!("expected Started");
        };
        assert_eq!(
            c1.job_stop(),
            carrick_el1_abi::JobStopWord::owed(epoch.raw())
        );
        assert_eq!(
            c2.job_stop(),
            carrick_el1_abi::JobStopWord::owed(epoch.raw())
        );
        let (park2, t4_early) = signals.park_member_for_stop(r2, epoch);
        assert_eq!(
            park2,
            ParkStopOutcome::Parked(epoch),
            "late thread dequeuing stop must park, not be refused"
        );
        assert_eq!(t4_early.notify_parent, None);
        let (park1, t4_done) = signals.park_member_for_stop(r1, epoch);
        assert_eq!(park1, ParkStopOutcome::Parked(epoch));
        assert_eq!(
            t4_done.notify_parent,
            Some(carrick_sched_core::process::job_control::ChildJobNotification::Stopped(sigstop))
        );
    }

    #[test]
    fn second_stop_cycle_includes_thread_created_after_continue() {
        let sigstop = LinuxSignal::for_signal_number(19).unwrap();
        let task = key(41, 11);
        let signals = fresh::<()>(task);
        let c1 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let c2 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let c3 = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
        let (r1, _p1) = admit_member(&signals, c1, 1);
        let (r2, _p2) = admit_member(&signals, c2, 2);
        let _ = signals.set_job_reach(JobReach::Ring);

        // Cycle 1: stop both r1 and r2, then SIGCONT leaves `[r1: Clear, r2: Clear]`.
        let _ = signals
            .enqueue_with_effects(task, Signal::STOP, None, None, false)
            .unwrap();
        let Some(CheckpointDelivery::Stop(t1)) =
            signals.take_checkpoint_delivery(r1, SigBlockMask::NONE, false)
        else {
            panic!("expected cycle 1 Stop ticket");
        };
        let (BeginStopOutcome::Started(e1), _) = signals.begin_stop(t1, false) else {
            panic!("expected cycle 1 Started");
        };
        let _ = signals.park_member_for_stop(r1, e1);
        let _ = signals.park_member_for_stop(r2, e1);
        assert_eq!(
            signals.wait_job_event(true, false, true),
            Some(JobReport::Stopped(sigstop))
        );
        let _ = signals
            .enqueue_with_effects(task, Signal::CONT, None, None, false)
            .unwrap();
        assert_eq!(
            signals.wait_job_event(false, true, true),
            Some(JobReport::Continued)
        );
        assert_eq!(signals.job_phase(), JobPhase::Running);

        // r2 leaves while Running (keeping `_p2` alive in this test verifies
        // `member_left` removes it from projections and never resurrects it);
        // r3 joins while Running.
        let _ = signals.member_left(r2);
        let (r3, _p3) = admit_member(&signals, c3, 3);

        // Cycle 2: r1 and r3 must both owe the second stop, and exited r2 must not block it.
        let _ = signals
            .enqueue_with_effects(task, Signal::STOP, None, None, false)
            .unwrap();
        let Some(CheckpointDelivery::Stop(t2)) =
            signals.take_checkpoint_delivery(r1, SigBlockMask::NONE, false)
        else {
            panic!("expected cycle 2 Stop ticket");
        };
        let (BeginStopOutcome::Started(e2), _) = signals.begin_stop(t2, false) else {
            panic!("expected cycle 2 Started");
        };
        assert!(e2 > e1);
        assert_eq!(
            c3.job_stop(),
            carrick_el1_abi::JobStopWord::owed(e2.raw()),
            "post-continue late thread must owe the second stop"
        );
        let (park1, early) = signals.park_member_for_stop(r1, e2);
        assert_eq!(park1, ParkStopOutcome::Parked(e2));
        assert_eq!(
            early.notify_parent, None,
            "CLD_STOPPED must wait for post-continue late thread"
        );
        let (park3, done) = signals.park_member_for_stop(r3, e2);
        assert_eq!(park3, ParkStopOutcome::Parked(e2));
        assert_eq!(
            done.notify_parent,
            Some(carrick_sched_core::process::job_control::ChildJobNotification::Stopped(sigstop))
        );
        assert_eq!(
            signals.wait_job_event(true, false, true),
            Some(JobReport::Stopped(sigstop))
        );
        assert_eq!(signals.wait_job_event(true, false, true), None);
    }
}
