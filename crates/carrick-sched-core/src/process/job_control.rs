//! Neutral group job-control state machine shared by the host kernel (`Task`)
//! and the Linux ring process owner (`NativeProcessSignals`).
//!
//! Semantic authority: POSIX.1-2017 "Signal Concepts", signal(7), wait(2),
//! waitid(2), and the #4267 conformance matrix oracle.
//!
//! No `std` dependencies, no locks, no scheduler callbacks: every transition
//! returns a `#[must_use]` [`JobEffects`] value that the caller applies after
//! releasing its graph and signal leaf locks.
use alloc::vec::Vec;

use super::LinuxSignal;

/// Linux asm-generic job-control signal numbers (identical on x86_64 and aarch64).
pub const SIGKILL_NUM: i32 = 9;
pub const SIGCONT_NUM: i32 = 18;
pub const SIGSTOP_NUM: i32 = 19;
pub const SIGTSTP_NUM: i32 = 20;
pub const SIGTTIN_NUM: i32 = 21;
pub const SIGTTOU_NUM: i32 = 22;

/// Whether `signal` is one of the four Linux job-control stop signals.
pub const fn is_stop_signal(signal: LinuxSignal) -> bool {
    matches!(
        signal.raw(),
        SIGSTOP_NUM | SIGTSTP_NUM | SIGTTIN_NUM | SIGTTOU_NUM
    )
}

/// Whether `signal` is a stop signal that POSIX ignores when default-actioned
/// in an orphaned process group (`SIGTSTP`, `SIGTTIN`, `SIGTTOU`).
pub const fn is_orphan_ignored_stop_signal(signal: LinuxSignal) -> bool {
    matches!(signal.raw(), SIGTSTP_NUM | SIGTTIN_NUM | SIGTTOU_NUM)
}

/// Whether `signal` is `SIGCONT`.
pub const fn is_continue_signal(signal: LinuxSignal) -> bool {
    signal.raw() == SIGCONT_NUM
}

/// Whether `signal` is `SIGKILL`.
pub const fn is_kill_signal(signal: LinuxSignal) -> bool {
    signal.raw() == SIGKILL_NUM
}

/// Identity of the most recent real group-stop transition.
/// Moved from host `TaskJobControl::wait_stop_epoch`.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub struct StopEpoch(u64);

impl StopEpoch {
    pub const ZERO: Self = Self(0);

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Advance the group-stop epoch, returning `None` only on overflow.
    /// Packed into the upper 62 bits of `ThreadControlSlot::job_stop`.
    pub const fn next(self) -> Option<Self> {
        const MAX_PACKED: u64 = (1u64 << 62) - 1;
        if self.0 >= MAX_PACKED {
            None
        } else {
            Some(Self(self.0 + 1))
        }
    }
}

/// Monotonic invalidation epoch advanced when `SIGCONT`, `SIGKILL`, or group
/// exit cancels any stop dequeued before that event.
/// Moved from host `JobControlStopInvalidationGeneration`.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub struct StopInvalidation(u64);

impl StopInvalidation {
    pub const ZERO: Self = Self(0);

    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Monotonic counter used solely for equality checks against dequeued stop
    /// tickets; wrapping after 2^64 invalidations is unreachable in practice.
    pub fn advance(&mut self) {
        self.0 = self.0.wrapping_add(1);
    }
}

/// Returned when [`StopEpoch`] reaches `u64::MAX` and cannot mint a new epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StopEpochExhausted;

/// Aggregate generation state for default stops (moved from host `Task`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DefaultStopGeneration {
    #[default]
    None,
    Pending,
    Cancelled,
}

/// Ticket snapshotted under the signal leaf when a default stop is dequeued.
/// If `SIGCONT`, `SIGKILL`, or exit advances `invalidation` before `T1`, the
/// dequeued stop is stale and must not park the group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StopTicket {
    pub signal: LinuxSignal,
    pub invalidation: StopInvalidation,
}

/// Whether every member of a native signal owner's group can be reached for a
/// non-terminal ring job-control stop.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JobReach {
    /// Every live member's exit is ring-owned and the carrier refuses host
    /// thread births: stops park in ring through `GroupJobControl`.
    Ring,
    /// At least one member is host-owned or the carrier may mint host-born
    /// threads: default stops stay pending (`awaits_stop_custody`).
    #[default]
    Deferred,
}

/// Group-wide stop phase.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JobPhase {
    #[default]
    Running,
    Stopping {
        signal: LinuxSignal,
        epoch: StopEpoch,
    },
    Stopped {
        signal: LinuxSignal,
        epoch: StopEpoch,
    },
    Terminal,
}

impl JobPhase {
    pub const fn active_epoch(self) -> Option<StopEpoch> {
        match self {
            Self::Stopping { epoch, .. } | Self::Stopped { epoch, .. } => Some(epoch),
            Self::Running | Self::Terminal => None,
        }
    }

    pub const fn is_stopped(self) -> bool {
        matches!(self, Self::Stopped { .. })
    }

    pub const fn is_stopping_or_stopped(self) -> bool {
        matches!(self, Self::Stopping { .. } | Self::Stopped { .. })
    }
}

/// Per-member participation state in the active stop epoch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MemberStop {
    #[default]
    Clear,
    Owed(StopEpoch),
    Parked(StopEpoch),
}

/// Waitable job-control state transition (without ptrace).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobReport {
    Stopped(LinuxSignal),
    Continued,
}

/// Parent `SIGCHLD` notification caused by `T4` or `T5`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildJobNotification {
    Stopped(LinuxSignal),
    Continued,
}

/// Result of attempting `T1` when a checkpoint dequeues a default stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BeginStopOutcome {
    /// `Running -> Stopping { signal, epoch }`; caller publishes `Owed(epoch)`
    /// words on all live members and reaches every member other than dequeuer.
    Started(StopEpoch),
    /// Already `Stopping` or `Stopped` (`T1'`): no new epoch or report.
    AlreadyStopping(StopEpoch),
    /// Orphaned group ignored `SIGTSTP`/`SIGTTIN`/`SIGTTOU` (`T2`).
    IgnoredOrphan,
    /// `SIGCONT`, `SIGKILL`, or exit invalidated the ticket before `T1`.
    StaleTicket,
    /// `Deferred` reach, `exec_caller` is set, or `Terminal`.
    Refused,
}

/// Result of attempting `T3` at a member's return checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkStopOutcome {
    /// Member transitioned to `Parked(epoch)` (and `T4` ran if `effects.notify_parent.is_some()`).
    Parked(StopEpoch),
    /// Phase moved before `P1` (e.g. `SIGCONT`, `SIGKILL`, or `Terminal`): caller
    /// applies the checkpoint's non-stop path (including any kept restart custody).
    Aborted,
    /// `JobReach` is not `Ring` or member is not owed this epoch (fail closed).
    Refused,
}

/// Rule `W1`: decision when a member parked in `JobStopPark` resumes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnparkDecision {
    /// (1) Terminal request or `phase == Terminal`: retire in ring (`T8`).
    Retire,
    /// (2) `SIGKILL` pending: leave park without running user code.
    Leave,
    /// (3)-(4) Re-park on `job_channel` for this epoch.
    Repark(StopEpoch),
}

/// Post-lock effects returned by every [`GroupJobControl`] transition.
/// Callers MUST apply these after releasing the graph and signal leaf locks.
#[must_use = "apply JobEffects after releasing graph and signal leaf locks"]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobEffects {
    /// Publish the process's `job_channel` (`T5`, `T6`, `T7`, `T7x`).
    pub wake_job_channel: bool,
    /// Interrupt/kick live members to reach their return checkpoints (`T0`, `T1`).
    pub reach_members: bool,
    /// Ring the owner-wait doorbell (`mark_native_signal_work`) for `HostParked` members (`T0`, `T1`).
    pub owner_doorbell: bool,
    /// The host holds a wait of a member that can see the signal just queued
    /// (#4350): ring the owner-wait doorbell, so the host reads that member's
    /// signals against its wait.
    pub signal_host_wait: bool,
    /// Re-sync `slot.non_interrupting()` across members (`JobReach` changed).
    pub sync_non_interrupting: bool,
    /// Clear `Wanted` words across live members (`T5'`, `T7x` while `Running`, refused `T1`).
    pub clear_wanted_words: bool,
    /// Notify the current parent with `SIGCHLD` (`T4`, `T5` from `Stopped`).
    pub notify_parent: Option<ChildJobNotification>,
    /// Counter: stale stop ticket refused at `T1`.
    pub stale_stop_ticket: bool,
    /// Counter: thread birth observed while `Stopped`.
    pub birth_while_stopped: bool,
    /// Counter: stop generated while `JobReach::Deferred`.
    pub stop_deferred_unreachable: bool,
}

impl JobEffects {
    pub const NONE: Self = Self {
        wake_job_channel: false,
        reach_members: false,
        owner_doorbell: false,
        signal_host_wait: false,
        sync_non_interrupting: false,
        clear_wanted_words: false,
        notify_parent: None,
        stale_stop_ticket: false,
        birth_while_stopped: false,
        stop_deferred_unreachable: false,
    };

    pub const fn is_empty(self) -> bool {
        // Every signal asks this and the answer is nearly always yes, so it is
        // one branch, not one for each field.
        !(self.wake_job_channel
            | self.reach_members
            | self.owner_doorbell
            | self.signal_host_wait
            | self.sync_non_interrupting
            | self.clear_wanted_words
            | self.notify_parent.is_some()
            | self.stale_stop_ticket
            | self.birth_while_stopped
            | self.stop_deferred_unreachable)
    }

    pub fn merge(&mut self, other: Self) {
        self.wake_job_channel |= other.wake_job_channel;
        self.reach_members |= other.reach_members;
        self.owner_doorbell |= other.owner_doorbell;
        self.signal_host_wait |= other.signal_host_wait;
        self.sync_non_interrupting |= other.sync_non_interrupting;
        self.clear_wanted_words |= other.clear_wanted_words;
        if self.notify_parent.is_none() {
            self.notify_parent = other.notify_parent;
        }
        self.stale_stop_ticket |= other.stale_stop_ticket;
        self.birth_while_stopped |= other.birth_while_stopped;
        self.stop_deferred_unreachable |= other.stop_deferred_unreachable;
    }
}

/// Core stop/continue state and generation ordering rules, moved from the host
/// kernel's `TaskJobControl` so host `Task` and ring `GroupJobControl` share
/// one implementation.
#[derive(Debug, Default)]
pub struct TaskStopCore {
    wait_stop_epoch: StopEpoch,
    stopped_by: Option<LinuxSignal>,
    pending_stop: Option<LinuxSignal>,
    pending_continue: bool,
    stop_invalidation_generation: StopInvalidation,
    default_stop_generation: DefaultStopGeneration,
}

impl TaskStopCore {
    pub const fn new() -> Self {
        Self {
            wait_stop_epoch: StopEpoch::ZERO,
            stopped_by: None,
            pending_stop: None,
            pending_continue: false,
            stop_invalidation_generation: StopInvalidation::ZERO,
            default_stop_generation: DefaultStopGeneration::None,
        }
    }

    pub const fn wait_stop_epoch(&self) -> StopEpoch {
        self.wait_stop_epoch
    }

    pub const fn stopped_by(&self) -> Option<LinuxSignal> {
        self.stopped_by
    }

    pub const fn invalidation(&self) -> StopInvalidation {
        self.stop_invalidation_generation
    }

    pub const fn has_pending_stop(&self) -> bool {
        self.pending_stop.is_some()
    }

    pub const fn has_pending_continue(&self) -> bool {
        self.pending_continue
    }

    pub fn set_stopped_by(&mut self, signal: Option<LinuxSignal>) {
        self.stopped_by = signal;
    }

    pub fn set_pending_stop(&mut self, signal: Option<LinuxSignal>) {
        self.pending_stop = signal;
    }

    pub fn set_pending_continue(&mut self, pending: bool) {
        self.pending_continue = pending;
    }

    pub fn take_pending_stop(&mut self) -> Option<LinuxSignal> {
        self.pending_stop.take()
    }

    pub fn record_signal_generation(&mut self, signal: LinuxSignal) {
        if is_stop_signal(signal) {
            self.default_stop_generation = DefaultStopGeneration::Pending;
        } else if is_continue_signal(signal) || is_kill_signal(signal) {
            self.stop_invalidation_generation.advance();
            self.default_stop_generation = DefaultStopGeneration::Cancelled;
        }
    }

    pub fn generation_for_dequeue(&self, signal: LinuxSignal) -> Option<StopInvalidation> {
        if !is_stop_signal(signal) {
            return None;
        }
        match self.default_stop_generation {
            DefaultStopGeneration::Pending => Some(self.stop_invalidation_generation),
            DefaultStopGeneration::None | DefaultStopGeneration::Cancelled => None,
        }
    }

    pub fn is_stop_generation_valid(&self, action_generation: Option<StopInvalidation>) -> bool {
        match action_generation {
            Some(generation) => generation == self.stop_invalidation_generation,
            None => self.default_stop_generation != DefaultStopGeneration::Cancelled,
        }
    }

    /// Host-path transition: publish a default stop immediately on the first
    /// vCPU applying the stop (no multi-thread `Stopping` barrier).
    /// Returns `Ok(true)` if the task transitioned to stopped, `Ok(false)` if
    /// already stopped or invalidated, and `Err(StopEpochExhausted)` only on
    /// epoch exhaustion.
    pub fn apply_immediate_stop(
        &mut self,
        signal: LinuxSignal,
        action_generation: Option<StopInvalidation>,
    ) -> Result<bool, StopEpochExhausted> {
        if !self.is_stop_generation_valid(action_generation) {
            return Ok(false);
        }
        if self.stopped_by.is_some() {
            return Ok(false);
        }
        let next = self.wait_stop_epoch.next().ok_or(StopEpochExhausted)?;
        self.stopped_by = Some(signal);
        self.wait_stop_epoch = next;
        self.pending_stop = Some(signal);
        Ok(true)
    }

    /// Resume from stopped state, optionally latching `pending_continue`.
    pub fn resume(&mut self, publish_continued: bool) -> bool {
        let changed = self.stopped_by.take().is_some();
        if changed && publish_continued {
            self.pending_continue = true;
        }
        changed
    }

    /// Read (and optionally consume) a pending job-control report.
    /// Matches host `Task::waitable_job_control_event`: stop is reported
    /// before continue.
    pub fn waitable_event(
        &mut self,
        include_stopped: bool,
        include_continued: bool,
        consume: bool,
    ) -> Option<JobReport> {
        if include_stopped && let Some(signal) = self.pending_stop {
            if consume {
                self.pending_stop = None;
            }
            return Some(JobReport::Stopped(signal));
        }
        if include_continued && self.pending_continue {
            if consume {
                self.pending_continue = false;
            }
            return Some(JobReport::Continued);
        }
        None
    }
}

/// Group-wide ring job-control owner (`Running -> Stopping{e} -> Stopped{e}`),
/// keyed by a stable per-thread key `K` (never a `RecordRef`, so rehoming
/// preserves participation and exec rekeys the survivor).
#[derive(Debug)]
pub struct GroupJobControl<K: Copy + Ord> {
    core: TaskStopCore,
    phase: JobPhase,
    reach: JobReach,
    exec_caller: Option<K>,
    members: Vec<(K, MemberStop)>,
}

impl<K: Copy + Ord> Default for GroupJobControl<K> {
    fn default() -> Self {
        Self::new(JobReach::Deferred)
    }
}

impl<K: Copy + Ord> GroupJobControl<K> {
    pub const fn new(reach: JobReach) -> Self {
        Self {
            core: TaskStopCore::new(),
            phase: JobPhase::Running,
            reach,
            exec_caller: None,
            members: Vec::new(),
        }
    }

    pub const fn phase(&self) -> JobPhase {
        self.phase
    }

    pub const fn reach(&self) -> JobReach {
        self.reach
    }

    pub const fn exec_caller(&self) -> Option<K> {
        self.exec_caller
    }

    pub const fn epoch(&self) -> StopEpoch {
        self.core.wait_stop_epoch()
    }

    pub const fn invalidation(&self) -> StopInvalidation {
        self.core.invalidation()
    }

    pub fn generation_for_dequeue(&self, signal: LinuxSignal) -> StopInvalidation {
        let _ = signal;
        self.core.invalidation()
    }

    pub fn member_stop(&self, key: K) -> MemberStop {
        self.members
            .binary_search_by_key(&key, |(k, _)| *k)
            .map_or(MemberStop::Clear, |idx| self.members[idx].1)
    }

    pub fn members(&self) -> &[(K, MemberStop)] {
        &self.members
    }

    /// Update cached [`JobReach`]. Callers re-sync `slot.non_interrupting()`
    /// when `effects.sync_non_interrupting` is set.
    pub fn set_reach(&mut self, reach: JobReach) -> JobEffects {
        if self.reach == reach {
            return JobEffects::NONE;
        }
        self.reach = reach;
        JobEffects {
            sync_non_interrupting: true,
            ..JobEffects::NONE
        }
    }

    /// `T0`: a stop signal was generated on this process (or on a thread of it).
    /// Returns `(discard_opposing_sigcont, set_wanted_words, effects)`.
    pub fn note_stop_generated(&mut self, signal: LinuxSignal) -> (bool, bool, JobEffects) {
        if self.reach == JobReach::Deferred {
            self.core.record_signal_generation(signal);
            return (
                false,
                false,
                JobEffects {
                    stop_deferred_unreachable: true,
                    ..JobEffects::NONE
                },
            );
        }
        if self.phase == JobPhase::Terminal {
            return (false, false, JobEffects::NONE);
        }
        self.core.record_signal_generation(signal);
        let want = self.phase == JobPhase::Running && self.exec_caller.is_none();
        let effects = if want {
            JobEffects {
                reach_members: true,
                owner_doorbell: true,
                ..JobEffects::NONE
            }
        } else {
            JobEffects::NONE
        };
        (true, want, effects)
    }

    /// `T1` / `T1'` / `T2`: a member's checkpoint dequeued a default stop with `ticket`.
    pub fn begin_stop(
        &mut self,
        ticket: StopTicket,
        group_orphaned: bool,
    ) -> (BeginStopOutcome, JobEffects) {
        if self.reach != JobReach::Ring
            || self.exec_caller.is_some()
            || self.phase == JobPhase::Terminal
        {
            return (
                BeginStopOutcome::Refused,
                JobEffects {
                    clear_wanted_words: true,
                    ..JobEffects::NONE
                },
            );
        }
        if group_orphaned && is_orphan_ignored_stop_signal(ticket.signal) {
            return (
                BeginStopOutcome::IgnoredOrphan,
                JobEffects {
                    clear_wanted_words: self.phase == JobPhase::Running,
                    ..JobEffects::NONE
                },
            );
        }
        if !self
            .core
            .is_stop_generation_valid(Some(ticket.invalidation))
        {
            return (
                BeginStopOutcome::StaleTicket,
                JobEffects {
                    clear_wanted_words: self.phase == JobPhase::Running,
                    stale_stop_ticket: true,
                    ..JobEffects::NONE
                },
            );
        }
        match self.phase {
            JobPhase::Stopping { epoch, .. } | JobPhase::Stopped { epoch, .. } => {
                (BeginStopOutcome::AlreadyStopping(epoch), JobEffects::NONE)
            }
            JobPhase::Running => {
                let Some(next_epoch) = self.core.wait_stop_epoch.next() else {
                    return (BeginStopOutcome::Refused, JobEffects::NONE);
                };
                self.core.wait_stop_epoch = next_epoch;
                self.phase = JobPhase::Stopping {
                    signal: ticket.signal,
                    epoch: next_epoch,
                };
                for (_, state) in &mut self.members {
                    *state = MemberStop::Owed(next_epoch);
                }
                (
                    BeginStopOutcome::Started(next_epoch),
                    JobEffects {
                        reach_members: true,
                        owner_doorbell: true,
                        ..JobEffects::NONE
                    },
                )
            }
            JobPhase::Terminal => (BeginStopOutcome::Refused, JobEffects::NONE),
        }
    }

    /// `T3` (+ `T4` if this was the last live member to park): member parks for `epoch`.
    pub fn park_member(
        &mut self,
        key: K,
        expected_epoch: StopEpoch,
    ) -> (ParkStopOutcome, JobEffects) {
        if self.reach != JobReach::Ring {
            return (ParkStopOutcome::Refused, JobEffects::NONE);
        }
        let (signal, epoch) = match self.phase {
            JobPhase::Stopping { signal, epoch } | JobPhase::Stopped { signal, epoch } => {
                (signal, epoch)
            }
            JobPhase::Running | JobPhase::Terminal => {
                return (ParkStopOutcome::Aborted, JobEffects::NONE);
            }
        };
        if epoch != expected_epoch {
            return (ParkStopOutcome::Aborted, JobEffects::NONE);
        }
        let Ok(index) = self.members.binary_search_by_key(&key, |(k, _)| *k) else {
            return (ParkStopOutcome::Refused, JobEffects::NONE);
        };
        match self.members[index].1 {
            MemberStop::Owed(e) | MemberStop::Parked(e) if e == epoch => {
                self.members[index].1 = MemberStop::Parked(epoch);
            }
            _ => return (ParkStopOutcome::Refused, JobEffects::NONE),
        }
        let effects = self.maybe_complete_stop(signal, epoch);
        (ParkStopOutcome::Parked(epoch), effects)
    }

    /// `T4`: if `Stopping(epoch)`, no `exec_caller`, and every live member is
    /// `Parked(epoch)`, transition to `Stopped(epoch)` and latch `report.stopped`.
    fn maybe_complete_stop(&mut self, signal: LinuxSignal, epoch: StopEpoch) -> JobEffects {
        if !matches!(self.phase, JobPhase::Stopping { epoch: e, .. } if e == epoch) {
            return JobEffects::NONE;
        }
        if self.exec_caller.is_some() || self.members.is_empty() {
            return JobEffects::NONE;
        }
        if !self
            .members
            .iter()
            .all(|(_, state)| *state == MemberStop::Parked(epoch))
        {
            return JobEffects::NONE;
        }
        self.phase = JobPhase::Stopped { signal, epoch };
        self.core.set_stopped_by(Some(signal));
        self.core.set_pending_stop(Some(signal));
        JobEffects {
            notify_parent: Some(ChildJobNotification::Stopped(signal)),
            ..JobEffects::NONE
        }
    }

    /// `T5` / `T5'`: `SIGCONT` was generated on this process (or on a thread of it).
    /// Returns `(discard_opposing_stops, effects)`.
    pub fn note_continue_generated(&mut self) -> (bool, JobEffects) {
        let sigcont = LinuxSignal::CONT;
        if self.reach == JobReach::Deferred {
            self.core.record_signal_generation(sigcont);
            return (false, JobEffects::NONE);
        }
        self.core.record_signal_generation(sigcont);
        match self.phase {
            JobPhase::Stopped { .. } => {
                self.phase = JobPhase::Running;
                self.core.set_stopped_by(None);
                self.core.set_pending_continue(true);
                self.clear_all_members();
                (
                    true,
                    JobEffects {
                        wake_job_channel: true,
                        clear_wanted_words: true,
                        notify_parent: Some(ChildJobNotification::Continued),
                        ..JobEffects::NONE
                    },
                )
            }
            JobPhase::Stopping { .. } => {
                self.phase = JobPhase::Running;
                self.core.set_stopped_by(None);
                self.clear_all_members();
                (
                    true,
                    JobEffects {
                        wake_job_channel: true,
                        clear_wanted_words: true,
                        ..JobEffects::NONE
                    },
                )
            }
            JobPhase::Running => (
                true,
                JobEffects {
                    clear_wanted_words: true,
                    ..JobEffects::NONE
                },
            ),
            JobPhase::Terminal => (false, JobEffects::NONE),
        }
    }

    /// `T6`: `SIGKILL` was generated on this process (or on a thread of it).
    pub fn note_kill_generated(&mut self) -> JobEffects {
        let sigkill = LinuxSignal::KILL;
        self.core.record_signal_generation(sigkill);
        if self.reach == JobReach::Deferred {
            return JobEffects::NONE;
        }
        match self.phase {
            JobPhase::Stopping { .. } | JobPhase::Stopped { .. } => {
                self.phase = JobPhase::Running;
                self.core.set_stopped_by(None);
                self.clear_all_members();
                JobEffects {
                    wake_job_channel: true,
                    clear_wanted_words: true,
                    ..JobEffects::NONE
                }
            }
            JobPhase::Running | JobPhase::Terminal => JobEffects {
                clear_wanted_words: self.phase == JobPhase::Running,
                ..JobEffects::NONE
            },
        }
    }

    /// `T7`: `begin_closing(Exit)` (including an exit upgrading a pending exec).
    pub fn begin_closing_exit(&mut self) -> JobEffects {
        let was_stopping = self.phase.is_stopping_or_stopped();
        let was_running = self.phase == JobPhase::Running;
        self.core.stop_invalidation_generation.advance();
        self.core.default_stop_generation = DefaultStopGeneration::Cancelled;
        self.phase = JobPhase::Terminal;
        self.core.set_stopped_by(None);
        self.exec_caller = None;
        self.clear_all_members();
        JobEffects {
            wake_job_channel: was_stopping,
            clear_wanted_words: was_running,
            ..JobEffects::NONE
        }
    }

    /// `T7x`: `begin_closing(Exec(caller))` after fallible checks succeeded.
    pub fn begin_closing_exec(&mut self, caller: K) -> JobEffects {
        if self.phase == JobPhase::Terminal {
            return JobEffects::NONE;
        }
        self.exec_caller = Some(caller);
        let clear_wanted_words = self.phase == JobPhase::Running;
        let wake_job_channel = self.phase.is_stopping_or_stopped();
        JobEffects {
            wake_job_channel,
            clear_wanted_words,
            ..JobEffects::NONE
        }
    }

    /// `T8`: a member exited or retired.
    pub fn member_left(&mut self, key: K) -> JobEffects {
        if let Ok(index) = self.members.binary_search_by_key(&key, |(k, _)| *k) {
            self.members.remove(index);
        }
        if let JobPhase::Stopping { signal, epoch } = self.phase {
            return self.maybe_complete_stop(signal, epoch);
        }
        JobEffects::NONE
    }

    /// Replace the tracked member set while `Running` before a
    /// `Running -> Stopping` transition so every live member owes the upcoming
    /// stop epoch. Returns `false` and leaves `members` unchanged if the group
    /// is not `Running`.
    pub fn replace_members_while_running(&mut self, keys: impl IntoIterator<Item = K>) -> bool {
        if self.phase != JobPhase::Running {
            return false;
        }
        self.members.clear();
        for key in keys {
            self.members.push((key, MemberStop::Clear));
        }
        self.members.sort_unstable_by_key(|(k, _)| *k);
        self.members.dedup_by_key(|(k, _)| *k);
        true
    }

    /// `T9`: a member joined (`register_root`, `register_child`, `register_thread_member`).
    /// Returns the `MemberStop` state to publish on the newborn's slot word.
    pub fn member_joined(&mut self, key: K) -> (MemberStop, JobEffects) {
        let (state, effects) = match self.phase {
            JobPhase::Stopping { epoch, .. } => (MemberStop::Owed(epoch), JobEffects::NONE),
            JobPhase::Stopped { epoch, .. } => (
                MemberStop::Owed(epoch),
                JobEffects {
                    birth_while_stopped: true,
                    ..JobEffects::NONE
                },
            ),
            JobPhase::Running | JobPhase::Terminal => (MemberStop::Clear, JobEffects::NONE),
        };
        match self.members.binary_search_by_key(&key, |(k, _)| *k) {
            Ok(index) => self.members[index].1 = state,
            Err(index) => self.members.insert(index, (key, state)),
        }
        (state, effects)
    }

    /// `T10`: exec committed; rekey `old_caller`'s `MemberStop` to `new_leader`
    /// and clear `exec_caller`. Returns the successor's `MemberStop` so the
    /// caller republishes its slot word.
    pub fn exec_committed(&mut self, old_caller: K, new_leader: K) -> MemberStop {
        let state = self
            .members
            .binary_search_by_key(&old_caller, |(k, _)| *k)
            .map(|index| self.members.remove(index).1)
            .unwrap_or(MemberStop::Clear);
        self.exec_caller = None;
        self.members.clear();
        if self.phase != JobPhase::Terminal {
            self.members.push((new_leader, state));
        }
        state
    }

    /// `W1`: rule evaluated under L when a member parked in `JobStopPark` resumes.
    pub fn unpark_decision(
        &self,
        key: K,
        parked_epoch: StopEpoch,
        terminal_requested: bool,
        kill_pending: bool,
    ) -> UnparkDecision {
        if terminal_requested || self.phase == JobPhase::Terminal {
            return UnparkDecision::Retire;
        }
        if kill_pending {
            return UnparkDecision::Leave;
        }
        match (self.phase.active_epoch(), self.member_stop(key)) {
            (Some(active), MemberStop::Parked(e))
                if active == parked_epoch && e == parked_epoch =>
            {
                UnparkDecision::Repark(parked_epoch)
            }
            (Some(active), MemberStop::Owed(e)) if active == e && e != parked_epoch => {
                UnparkDecision::Repark(e)
            }
            _ => UnparkDecision::Leave,
        }
    }

    pub fn wait_event(
        &mut self,
        include_stopped: bool,
        include_continued: bool,
        consume: bool,
    ) -> Option<JobReport> {
        self.core
            .waitable_event(include_stopped, include_continued, consume)
    }

    fn clear_all_members(&mut self) {
        for (_, state) in &mut self.members {
            *state = MemberStop::Clear;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(n: i32) -> LinuxSignal {
        LinuxSignal::for_signal_number(n).expect("valid signal")
    }

    #[test]
    fn single_and_two_thread_stop_reports_only_after_last_member_parks() {
        let mut jc = GroupJobControl::new(JobReach::Ring);
        let (s1, _) = jc.member_joined(1u32);
        let (s2, _) = jc.member_joined(2u32);
        assert_eq!((s1, s2), (MemberStop::Clear, MemberStop::Clear));

        let stop = sig(SIGSTOP_NUM);
        let (discard, want, eff) = jc.note_stop_generated(stop);
        assert!(discard && want && eff.reach_members && eff.owner_doorbell);
        let ticket = StopTicket {
            signal: stop,
            invalidation: jc.generation_for_dequeue(stop),
        };
        let (started, eff) = jc.begin_stop(ticket, false);
        let epoch = match started {
            BeginStopOutcome::Started(epoch) => epoch,
            other => panic!("expected Started, got {other:?}"),
        };
        assert!(eff.reach_members && eff.owner_doorbell);
        assert_eq!(jc.member_stop(1), MemberStop::Owed(epoch));
        assert_eq!(jc.member_stop(2), MemberStop::Owed(epoch));

        // First member parks: still Stopping, no WUNTRACED event yet.
        let (p1, e1) = jc.park_member(1, epoch);
        assert_eq!(p1, ParkStopOutcome::Parked(epoch));
        assert!(e1.notify_parent.is_none());
        assert_eq!(jc.wait_event(true, true, false), None);

        // Second member parks: Stopped and one WUNTRACED event latched.
        let (p2, e2) = jc.park_member(2, epoch);
        assert_eq!(p2, ParkStopOutcome::Parked(epoch));
        assert_eq!(e2.notify_parent, Some(ChildJobNotification::Stopped(stop)));
        assert_eq!(
            jc.wait_event(true, true, false),
            Some(JobReport::Stopped(stop))
        );
        assert_eq!(
            jc.wait_event(true, true, true),
            Some(JobReport::Stopped(stop))
        );
        assert_eq!(jc.wait_event(true, true, true), None);

        // Repeated stop while stopped creates no second report (T1').
        let t2 = StopTicket {
            signal: stop,
            invalidation: jc.generation_for_dequeue(stop),
        };
        assert_eq!(
            jc.begin_stop(t2, false).0,
            BeginStopOutcome::AlreadyStopping(epoch)
        );
        assert_eq!(jc.wait_event(true, true, true), None);

        // SIGCONT resumes and latches WCONTINUED.
        let (discard_stops, eff) = jc.note_continue_generated();
        assert!(discard_stops && eff.wake_job_channel);
        assert_eq!(eff.notify_parent, Some(ChildJobNotification::Continued));
        assert_eq!(jc.phase(), JobPhase::Running);
        assert_eq!(jc.wait_event(true, true, true), Some(JobReport::Continued));
    }

    #[test]
    fn sigcont_while_stopping_reports_nothing_and_invalidates_stale_ticket() {
        let mut jc = GroupJobControl::new(JobReach::Ring);
        let _ = jc.member_joined(1u32);
        let _ = jc.member_joined(2u32);
        let stop = sig(SIGSTOP_NUM);
        let _ = jc.note_stop_generated(stop);
        let stale = StopTicket {
            signal: stop,
            invalidation: jc.generation_for_dequeue(stop),
        };
        let (discard, eff) = jc.note_continue_generated();
        assert!(discard && eff.clear_wanted_words && !eff.wake_job_channel);
        let (res, eff) = jc.begin_stop(stale, false);
        assert_eq!(res, BeginStopOutcome::StaleTicket);
        assert!(eff.stale_stop_ticket && eff.clear_wanted_words);

        // Fresh stop -> park one -> SIGCONT while Stopping -> no report.
        let _ = jc.note_stop_generated(stop);
        let fresh = StopTicket {
            signal: stop,
            invalidation: jc.generation_for_dequeue(stop),
        };
        let BeginStopOutcome::Started(epoch) = jc.begin_stop(fresh, false).0 else {
            panic!("expected fresh start");
        };
        assert_eq!(jc.park_member(1, epoch).0, ParkStopOutcome::Parked(epoch));
        let (_, eff) = jc.note_continue_generated();
        assert!(eff.wake_job_channel && eff.notify_parent.is_none());
        assert_eq!(jc.wait_event(true, true, true), None);
    }

    #[test]
    fn exec_during_stopping_prevents_t4_until_commit_and_w1_retires_first() {
        let mut jc = GroupJobControl::new(JobReach::Ring);
        let _ = jc.member_joined(1u32);
        let _ = jc.member_joined(2u32);
        let stop = sig(SIGSTOP_NUM);
        let _ = jc.note_stop_generated(stop);
        let ticket = StopTicket {
            signal: stop,
            invalidation: jc.generation_for_dequeue(stop),
        };
        let BeginStopOutcome::Started(epoch) = jc.begin_stop(ticket, false).0 else {
            panic!("expected start");
        };
        let _ = jc.park_member(2, epoch);
        // Member 1 starts exec: wakes parked sibling 2, keeps member 1 Owed.
        let eff = jc.begin_closing_exec(1);
        assert!(eff.wake_job_channel);
        // W1 checks terminal_requested BEFORE SIGKILL / repark.
        assert_eq!(
            jc.unpark_decision(2, epoch, true, true),
            UnparkDecision::Retire
        );
        let eff = jc.member_left(2);
        assert!(eff.notify_parent.is_none());
        // Exec commits, rekeying member 1's Owed(epoch) to leader tid 1.
        let successor_state = jc.exec_committed(1, 1);
        assert_eq!(successor_state, MemberStop::Owed(epoch));
        assert_eq!(jc.exec_caller(), None);
        let (parked, eff) = jc.park_member(1, epoch);
        assert_eq!(parked, ParkStopOutcome::Parked(epoch));
        assert_eq!(eff.notify_parent, Some(ChildJobNotification::Stopped(stop)));
    }

    #[test]
    fn kill_while_stopped_produces_no_continued_and_t7_is_absorbing() {
        let mut jc = GroupJobControl::new(JobReach::Ring);
        let _ = jc.member_joined(1u32);
        let stop = sig(SIGSTOP_NUM);
        let _ = jc.note_stop_generated(stop);
        let ticket = StopTicket {
            signal: stop,
            invalidation: jc.generation_for_dequeue(stop),
        };
        let BeginStopOutcome::Started(epoch) = jc.begin_stop(ticket, false).0 else {
            panic!("expected start");
        };
        let _ = jc.park_member(1, epoch);
        assert_eq!(
            jc.unpark_decision(1, epoch, false, false),
            UnparkDecision::Repark(epoch)
        );
        assert_eq!(
            jc.unpark_decision(1, epoch, false, true),
            UnparkDecision::Leave
        );
        let eff = jc.note_kill_generated();
        assert!(eff.wake_job_channel && eff.notify_parent.is_none());
        assert_eq!(
            jc.unpark_decision(1, epoch, false, true),
            UnparkDecision::Leave
        );
        assert_eq!(jc.wait_event(false, true, true), None);

        let eff = jc.begin_closing_exit();
        assert_eq!(jc.phase(), JobPhase::Terminal);
        let _ = eff;
        let (discard, want, _) = jc.note_stop_generated(stop);
        assert!(!discard && !want);
        assert_eq!(
            jc.unpark_decision(1, epoch, false, false),
            UnparkDecision::Retire
        );
    }

    #[test]
    fn raw_exit_of_last_unparked_member_completes_t4() {
        let mut jc = GroupJobControl::new(JobReach::Ring);
        let _ = jc.member_joined(1u32);
        let _ = jc.member_joined(2u32);
        let stop = sig(SIGSTOP_NUM);
        let _ = jc.note_stop_generated(stop);
        let ticket = StopTicket {
            signal: stop,
            invalidation: jc.generation_for_dequeue(stop),
        };
        let BeginStopOutcome::Started(epoch) = jc.begin_stop(ticket, false).0 else {
            panic!("expected start");
        };
        assert!(jc.park_member(1, epoch).1.notify_parent.is_none());
        let eff = jc.member_left(2);
        assert_eq!(eff.notify_parent, Some(ChildJobNotification::Stopped(stop)));
        assert_eq!(
            jc.phase(),
            JobPhase::Stopped {
                signal: stop,
                epoch
            }
        );
    }

    #[test]
    fn replace_members_while_running_refreshes_membership_and_refuses_non_running() {
        let mut jc = GroupJobControl::new(JobReach::Ring);
        let stop = sig(SIGSTOP_NUM);
        let _ = jc.member_joined(1u32);
        // Simulate exec_committed leaving only [leader].
        let _ = jc.exec_committed(1u32, 1u32);
        assert_eq!(jc.members(), &[(1u32, MemberStop::Clear)]);

        // Late thread 2 born while Running is materialized before begin_stop.
        assert!(jc.replace_members_while_running([2u32, 1u32, 2u32]));
        assert_eq!(
            jc.members(),
            &[(1u32, MemberStop::Clear), (2u32, MemberStop::Clear)]
        );

        let _ = jc.note_stop_generated(stop);
        let t1 = StopTicket {
            signal: stop,
            invalidation: jc.generation_for_dequeue(stop),
        };
        let BeginStopOutcome::Started(e1) = jc.begin_stop(t1, false).0 else {
            panic!("expected cycle 1 start");
        };
        // Refused while Stopping and must preserve active membership/state.
        assert!(!jc.replace_members_while_running([9u32]));
        assert_eq!(jc.member_stop(1u32), MemberStop::Owed(e1));
        assert_eq!(jc.member_stop(2u32), MemberStop::Owed(e1));

        assert!(jc.park_member(1u32, e1).1.notify_parent.is_none());
        assert_eq!(
            jc.park_member(2u32, e1).1.notify_parent,
            Some(ChildJobNotification::Stopped(stop))
        );
        // Refused while Stopped.
        assert!(!jc.replace_members_while_running([9u32]));

        // Continue leaves [1: Clear, 2: Clear]; member 2 exited, member 3 joined.
        let _ = jc.note_continue_generated();
        assert!(jc.replace_members_while_running([3u32, 1u32]));
        let _ = jc.note_stop_generated(stop);
        let t2 = StopTicket {
            signal: stop,
            invalidation: jc.generation_for_dequeue(stop),
        };
        let BeginStopOutcome::Started(e2) = jc.begin_stop(t2, false).0 else {
            panic!("expected cycle 2 start");
        };
        assert!(jc.park_member(1u32, e2).1.notify_parent.is_none());
        assert_eq!(
            jc.park_member(3u32, e2).1.notify_parent,
            Some(ChildJobNotification::Stopped(stop))
        );

        let _ = jc.begin_closing_exit();
        // Refused while Terminal.
        assert!(!jc.replace_members_while_running([1u32]));
    }
}
