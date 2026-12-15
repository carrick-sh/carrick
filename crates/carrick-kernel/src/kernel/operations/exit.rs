//! Task exit, thread retirement, and file-table and MM I/O retirement operations.
//!
//! Governs the two-phase task exit protocol (`prepare_task_exit` -> `commit_task_exit`),
//! non-final thread retirement (`exit_thread`), child reparenting / subreaper adoption,
//! exit subscription notification, and unreferenced file table and MM I/O retirement.

use crate::kernel::registry::RegistryWriteGuardExt;
use std::collections::BTreeSet;
use std::sync::Arc;

use carrick_fatal::carrick_fatal;
use carrick_hal::KernelTransactionId;

use super::{
    KernelFailpoint, KernelOperationError, TaskSetReservation, check_failpoint, next_revision,
};
use crate::kernel::core::{
    FileCloseBatch, FileCloseDisposition, FileCloseEvent, Kernel, KernelContext, RegistryState,
    RetiredThreadRecord, RetiringTaskRecord, TaskExitSubscriber, TaskRecord, TaskRevision,
    VforkReleaseReason, ZombieRecord,
};
use crate::kernel::ids::{FileTableId, LinuxTid, TaskId};
use crate::kernel::objects::{FileTable, LinuxWaitStatus, Mm, TaskKey, TaskLifecycle, Zombie};

/// Whether `record`'s ring-owned members hold `target` (#4125). A ring
/// birth on a ring-stocked page is served under the process's host context,
/// whose fd table is the host leader's, and no host thread of it ever joins
/// the graph. The page, the neutral owner of membership, let the leader
/// retire without ending the process only because such a member lives (the
/// registry's dead leader), and that member lives until the process's
/// terminal: so the leader's table is held while the task is live, as Linux
/// keeps a thread group's table while any member lives. The terminal
/// retires it with the task excluded (`retire_file_table_for_exiting_task`).
fn ring_members_hold_file_table(record: &TaskRecord, target: &Arc<FileTable>) -> bool {
    let Some(leader) = record
        .dead_leader
        .as_ref()
        .and_then(|dead| dead.thread.upgrade())
    else {
        return false;
    };
    if !Arc::ptr_eq(leader.resources().files_ref(), target) {
        return false;
    }
    record
        .task
        .shared()
        .pending_signals()
        .lifecycle_lease()
        .ring_stocked()
}

/// Which authority already removed the departing thread from the ABI census.
#[derive(Debug)]
pub(in crate::kernel) enum ThreadRetirementLane {
    Host,
    HostAdopted(crate::kernel::thread_ledger::PublishedAbiThread),
    ExitedInZone {
        storage: crate::kernel::thread_retirement::RetirementReservation,
        revisions: crate::kernel::revision_capacity::RevisionReservation,
    },
}

impl From<carrick_sched_core::process::exit::ExitTopologyChanged> for KernelOperationError {
    fn from(error: carrick_sched_core::process::exit::ExitTopologyChanged) -> Self {
        Self::ExitTopologyChanged(error.0.id)
    }
}

type PreparedExitParticipant = carrick_sched_core::process::exit::PreparedExitParticipant<
    crate::kernel::revision_capacity::RevisionReservation,
>;

impl carrick_sched_core::process::exit::ExitLive<crate::kernel::container::ContainerId>
    for TaskRecord
{
    type Credit = crate::kernel::revision_capacity::RevisionReservation;
    type Error = KernelOperationError;
    fn exit_container(&self) -> crate::kernel::container::ContainerId {
        self.task.container().id()
    }
    fn exit_lifecycle(&self) -> TaskLifecycle {
        self.task.lifecycle()
    }
    fn exit_children(&self) -> BTreeSet<TaskKey> {
        self.task.children_set()
    }
    fn exit_autoreaps(&self) -> bool {
        self.task.autoreaps_children()
    }
    fn exit_revision(&self) -> TaskRevision {
        self.revision
    }
    fn exit_reserve_credit(&self) -> Result<Self::Credit, Self::Error> {
        self.task
            .reserve_exit_participant_revision(self.revision)
            .ok_or(KernelOperationError::RevisionExhausted)
    }
}
pub(in crate::kernel) struct HostExitMember(crate::kernel::objects::ThreadRef);
impl carrick_sched_core::process::exit::ExitMemberIdentity for HostExitMember {
    fn member_task(&self) -> TaskKey {
        self.0.task_key()
    }
}
struct HostExitMemberWithRegistry<'a> {
    member: HostExitMember,
    registry: &'a crate::kernel::registry::Registry,
}
impl carrick_sched_core::process::exit::ExitMember for HostExitMemberWithRegistry<'_> {
    fn exit_task(&self) -> TaskKey {
        self.member.0.task_key()
    }
    fn commit_terminal_retirement(
        &self,
        retirement: carrick_sched_core::process::exit::ExitMemberRetirement,
    ) -> Result<(), carrick_sched_core::process::exit::ExitMemberRetirementRefused> {
        self.commit_with_observer(retirement, || {})
    }
}
impl HostExitMemberWithRegistry<'_> {
    fn commit_with_observer(
        &self,
        retirement: carrick_sched_core::process::exit::ExitMemberRetirement,
        observe: impl FnOnce(),
    ) -> Result<(), carrick_sched_core::process::exit::ExitMemberRetirementRefused> {
        // after_release owns only detached effect values here. No topology,
        // scheduler, object, wait-queue or ledger-settling guard is retained.
        // Drop this guard before cancel_members invokes a reentrant callback.
        let guard = self.registry.settled().write();
        let result = carrick_core::terminal::commit_process_member_retirement(
            retirement,
            self.member.0.task_key(),
            self.member.0.control_slot(),
            &guard.retiring_capability(),
        )
        .ok_or(carrick_sched_core::process::exit::ExitMemberRetirementRefused);
        // Production passes a no-op; deterministic tests inspect publication
        // before this guard drops, without running cancellation callbacks.
        observe();
        result
    }
}
impl carrick_sched_core::process::exit::ExitEffectSource<crate::kernel::container::ContainerId>
    for TaskRecord
{
    type Member = HostExitMember;
    type Resources = Vec<Arc<FileTable>>;
    fn exit_members(&self) -> (Vec<Self::Member>, Self::Resources) {
        let mut members = Vec::new();
        let mut files = Vec::new();
        let mut seen = BTreeSet::new();
        for key in self.task.thread_keys() {
            if let Some(thread) = self.task.thread(key.tid) {
                let table = thread.resources().files();
                if seen.insert(table.id()) {
                    files.push(table);
                }
                members.push(HostExitMember(thread));
            }
        }
        (members, files)
    }
    fn exit_begin(&self) -> bool {
        self.task.begin_exit()
    }
}
pub(in crate::kernel) struct HostExitParent(Arc<crate::kernel::objects::Task>);
impl carrick_sched_core::process::exit::ExitSignalSource for HostExitParent {
    fn exit_signal_state(
        &self,
        signal: crate::kernel::ids::LinuxSignal,
    ) -> carrick_sched_core::process::exit::ExitSignalState {
        let action = self.0.shared().sighand().action_entry(signal);
        let blocked = self.0.threads().iter().any(|thread| {
            let state = thread.signal_state.lock();
            thread.blocked_mask().contains(signal.raw())
                || state
                    .active_wait_set()
                    .is_some_and(|set| set.contains(signal.raw()))
        });
        crate::kernel::objects::signal::child_exit_signal_state(signal, action, blocked)
    }
}
impl carrick_sched_core::process::exit::ExitNotificationSource for TaskRecord {
    type Target = HostExitParent;
    fn exit_notification_target(&self) -> HostExitParent {
        HostExitParent(Arc::clone(&self.task))
    }
}
impl carrick_sched_core::process::exit::ExitLivePublication<crate::kernel::container::ContainerId>
    for TaskRecord
{
    fn exit_reparent(&mut self, parent: Option<TaskKey>) {
        self.task.reparent(parent);
    }
    fn exit_publish_children(&mut self, children: BTreeSet<TaskKey>) {
        self.task.publish_prepared_children(children);
    }
    fn exit_forget_child(&mut self, child: TaskKey) {
        self.task.remove_child(child);
    }
    fn exit_publish_credit(&mut self, participant: PreparedExitParticipant) {
        self.revision = participant.publish(self.revision, |credit, current| {
            self.task.consume_reserved_revision(credit, current)
        });
    }
}
impl
    carrick_sched_core::process::exit::ExitZombiePublication<
        crate::kernel::revision_capacity::RevisionReservation,
    > for ZombieRecord
{
    fn exit_reparent(&mut self, parent: Option<TaskKey>) {
        self.zombie.parent = parent;
    }
    fn exit_publish_autoreap(
        &mut self,
        accounting: carrick_sched_core::process::exit::DeferredAutoreap<
            crate::kernel::revision_capacity::RevisionReservation,
        >,
    ) {
        self.autoreap = Some(accounting);
    }
    fn exit_reparent_autoreap(
        &mut self,
        parent: carrick_sched_core::process::exit::AutoreapParent<
            crate::kernel::revision_capacity::RevisionReservation,
        >,
    ) {
        if let Some(accounting) = &mut self.autoreap {
            accounting.reparent(parent);
        }
    }
    fn exit_take_autoreap(
        &mut self,
    ) -> Option<
        carrick_sched_core::process::exit::DeferredAutoreap<
            crate::kernel::revision_capacity::RevisionReservation,
        >,
    > {
        self.autoreap.take()
    }
}
impl carrick_sched_core::process::exit::ExitRetiring for RetiringTaskRecord {
    fn exit_key(&self) -> TaskKey {
        self.task.key()
    }
}
impl carrick_sched_core::process::exit::ExitZombie for ZombieRecord {
    fn exit_parent(&self) -> Option<TaskKey> {
        self.zombie.parent
    }
    fn exit_key(&self) -> TaskKey {
        self.zombie.key
    }
    fn exit_is_autoreap(&self) -> bool {
        self.autoreap.is_some()
    }
}
impl From<carrick_sched_core::process::exit::ExitError<KernelOperationError>>
    for KernelOperationError
{
    fn from(error: carrick_sched_core::process::exit::ExitError<KernelOperationError>) -> Self {
        use carrick_sched_core::process::exit::ExitError;
        match error {
            ExitError::Unknown(id) => Self::UnknownTask(id),
            ExitError::Stale(id) => Self::StaleTaskGeneration(id),
            ExitError::Busy(id) => Self::TaskBusy(id),
            ExitError::AlreadyExiting(id) => Self::AlreadyExiting(id),
            ExitError::Topology(id) => Self::ExitTopologyChanged(id),
            ExitError::Resource(error) => error,
        }
    }
}

/// Exit publication token whose fallible topology and revision checks have
/// completed. Dropping it leaves the task graph unchanged and releases every
/// affected identity reservation.
#[derive(Debug)]
pub struct PreparedTaskExit {
    pub(super) reservation: TaskSetReservation,
    pub(super) task: TaskKey,
    topology: carrick_sched_core::process::exit::PreparedExitTopology<
        crate::kernel::revision_capacity::RevisionReservation,
    >,
    pub(super) registry_zombie: Zombie,
    pub(super) result_zombie: Zombie,
    identity: super::identity::TaskIdentity,
}

/// Signal-visible retirement has committed, while completion remains reserved.
/// The caller must finish its already-prepared clear/wake outside graph locks,
/// then consume this token. No suspension or recoverable operation is allowed
/// between retirement and publication; abandonment fails closed.
#[must_use = "retired task completion must be published after terminal memory work"]
pub struct RetiredTaskExit<F: FnOnce() -> Result<Zombie, KernelOperationError>> {
    publish: Option<F>,
}

impl<F: FnOnce() -> Result<Zombie, KernelOperationError>> RetiredTaskExit<F> {
    pub fn publish(mut self) -> Result<Zombie, KernelOperationError> {
        let publish = self.publish.take().unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::task_exit_publication",
                "retired task publication was consumed twice"
            )
        });
        publish()
    }
}

impl<F: FnOnce() -> Result<Zombie, KernelOperationError>> Drop for RetiredTaskExit<F> {
    fn drop(&mut self) {
        if self.publish.is_some() {
            carrick_fatal!(
                "kernel::task_exit_publication",
                "retired task publication was abandoned"
            );
        }
    }
}

impl PreparedTaskExit {
    pub const fn task(&self) -> TaskKey {
        self.task
    }

    pub const fn transaction(&self) -> KernelTransactionId {
        self.reservation.transaction
    }

    /// The exiting task's identity in the reserved snapshot that admitted
    /// this exit. Retirement removes the task from the live graph, so an
    /// exit record built after it (the ProcessExit lifecycle event, #2020)
    /// takes its identity from here, never from a live-task lookup.
    pub const fn identity(&self) -> super::identity::TaskIdentity {
        self.identity
    }

    /// Who will consume the zombie this exit publishes.
    ///
    /// A parentless zombie is NOT by itself a defect: a container's
    /// pid-namespace init has no parent inside its namespace, and a task its
    /// init left behind when it exited has none either — `retire_container`
    /// reaps both. The defect is a parentless zombie published while the
    /// namespace init was still live and should have adopted it.
    pub(crate) fn zombie_reaper(&self) -> crate::observe::ZombieReaper {
        match self.result_zombie.parent {
            Some(parent) => crate::observe::ZombieReaper::Parent(parent),
            None => match self.topology.namespace_init() {
                Some(init) if init != self.task => crate::observe::ZombieReaper::Unreapable,
                _ => crate::observe::ZombieReaper::ContainerRetirement,
            },
        }
    }

    /// Retire signal-visible membership, retaining the entire completion
    /// transaction until the caller finishes its prepared clear and wake.
    pub fn retire_notifying<F: FnOnce(Option<TaskKey>)>(
        self,
        notify_parent: F,
    ) -> Result<
        RetiredTaskExit<impl FnOnce() -> Result<Zombie, KernelOperationError> + use<F>>,
        KernelOperationError,
    > {
        let kernel = Arc::clone(&self.reservation.kernel);
        kernel.retire_task_exit_notifying(self, notify_parent)
    }

    pub fn commit(self) -> Result<Zombie, KernelOperationError> {
        let kernel = Arc::clone(&self.reservation.kernel);
        kernel.commit_task_exit(self)
    }

    pub fn commit_notifying(
        self,
        notify_parent: impl FnOnce(Option<TaskKey>),
    ) -> Result<Zombie, KernelOperationError> {
        let kernel = Arc::clone(&self.reservation.kernel);
        kernel.commit_task_exit_notifying(self, notify_parent)
    }
}

impl Kernel {
    pub(crate) fn retire_mm_io_state_if_unreferenced(&self, target: &Arc<Mm>) {
        let live = self
            .registry()
            .settled()
            .read()
            .tasks
            .values()
            .any(|record| Arc::ptr_eq(&record.task.shared().mm(), target));
        if !live {
            target.clear_io_uring_mappings();
        }
    }

    /// Whether any registered thread outside `excluded` still holds `target`
    /// as its file table. The exclusion lets a process-terminal path retire
    /// its own table while its last thread is still registered — Linux
    /// `exit_files` runs before `exit_notify` — so that fd teardown never
    /// waits behind the exit publication or anything it serialises with.
    pub(in crate::kernel) fn file_table_is_live_excluding(
        &self,
        target: &Arc<FileTable>,
        excluded: Option<TaskKey>,
    ) -> bool {
        let state = self.registry().settled().read();
        state
            .tasks
            .values()
            .filter(|record| excluded.is_none_or(|excluded| record.task.key() != excluded))
            .any(|record| {
                record.task.owns_file_table(target) || ring_members_hold_file_table(record, target)
            })
    }

    /// Current FileTable generations of one exact live task. Exec/CLONE_FILES
    /// lifecycle glue uses this to authenticate a notification's owner-local
    /// alias after an old shared table changes concurrently with exec.
    pub(crate) fn task_file_tables_exact(&self, target: TaskKey) -> Vec<Arc<FileTable>> {
        let state = self.registry().settled().read();
        let Some(task) = state
            .tasks
            .get(&target.id)
            .map(|record| &record.task)
            .filter(|task| task.key() == target && task.lifecycle() == TaskLifecycle::Live)
        else {
            return Vec::new();
        };
        let mut tables = Vec::new();
        for thread_key in task.thread_keys() {
            let Some(thread) = task.thread(thread_key.tid) else {
                continue;
            };
            let files = thread.resources().files();
            if !tables.iter().any(|observed| Arc::ptr_eq(observed, &files)) {
                tables.push(files);
            }
        }
        tables
    }

    pub(crate) fn retire_file_table_if_unreferenced(&self, target: &Arc<FileTable>) {
        self.retire_file_table_generation(target, None, None);
    }

    /// Retire `target` on behalf of `exiting`, whose last thread may still be
    /// registered: the process-terminal path closes the process's fds BEFORE
    /// it takes the retirement topology lock and publishes the exit, so the
    /// exiting task itself must not count as a live holder. Every other task
    /// sharing the table (`CLONE_FILES` without `CLONE_THREAD`) still keeps
    /// it alive. Idempotent: a second call finds the generation drained.
    pub(crate) fn retire_file_table_for_exiting_task(
        &self,
        target: &Arc<FileTable>,
        exiting: TaskKey,
    ) {
        self.retire_file_table_generation(target, None, Some(exiting));
    }

    pub(super) fn retire_file_table_generation(
        &self,
        target: &Arc<FileTable>,
        successor: Option<&Arc<FileTable>>,
        exiting: Option<TaskKey>,
    ) {
        if self.file_table_is_live_excluding(target, exiting) {
            return;
        }
        let events = target.drain_functional_refs();
        if events.is_empty() {
            return;
        }
        let successor_slots = successor.map(|table| table.read_open_files());
        let events = events
            .into_iter()
            .map(|(fd, slot)| {
                let disposition = successor_slots
                    .as_ref()
                    .and_then(|slots| slots.get(&fd))
                    .filter(|survivor| Arc::ptr_eq(&survivor.description, &slot.description))
                    .map_or(FileCloseDisposition::Closed, |_| {
                        FileCloseDisposition::Transferred
                    });
                FileCloseEvent {
                    fd,
                    slot,
                    disposition,
                }
            })
            .collect();
        self.enqueue_file_close_batch(Box::new(FileCloseBatch {
            table: target.id(),
            events,
            next: None,
        }));
    }

    pub(in crate::kernel) fn enqueue_file_close_batch(&self, mut batch: Box<FileCloseBatch>) {
        let mut pending = self.pending_file_closes.lock();
        batch.next = pending.take();
        *pending = Some(batch);
    }

    pub(crate) fn take_file_close_events(&self, table: FileTableId) -> Vec<FileCloseEvent> {
        let mut pending = self.pending_file_closes.lock();
        let mut link = &mut *pending;
        loop {
            if link.as_ref().is_some_and(|batch| batch.table == table) {
                if let Some(mut batch) = link.take() {
                    *link = batch.next.take();
                    return std::mem::take(&mut batch.events);
                }
            }
            match link {
                Some(batch) => link = &mut batch.next,
                None => return Vec::new(),
            }
        }
    }

    pub fn register_task_exit_subscriber<T>(
        &self,
        task_id: TaskId,
        subscriber: &Arc<T>,
    ) -> Option<TaskKey>
    where
        T: TaskExitSubscriber + 'static,
    {
        let state = self.registry().settled().read();
        if let Some(record) = state.tasks.get(&task_id) {
            let task = record.task.key();
            self.exit_subscribers.register(task, subscriber);
            return Some(task);
        }
        if let Some(record) = state.retiring_tasks.get(&task_id) {
            self.exit_subscribers
                .register(record.task.key(), subscriber);
            return Some(record.task.key());
        }
        let exited = state
            .zombies
            .get(&task_id)
            .map(|record| record.zombie.clone());
        drop(state);
        if let Some(zombie) = &exited {
            subscriber.publish_exit(zombie.status);
        }
        exited.map(|zombie| zombie.key)
    }

    /// Retire one non-final thread from the authoritative task graph. The TID
    /// claim drains only after every captured context releases its thread Arc.
    pub fn exit_thread(
        self: &Arc<Self>,
        context: &KernelContext,
        failpoint: Option<KernelFailpoint>,
    ) -> Result<TaskRevision, KernelOperationError> {
        self.sweep_retired_threads();
        if !Arc::ptr_eq(self, &context.kernel) {
            return Err(KernelOperationError::ForeignContext);
        }
        check_failpoint(failpoint, KernelFailpoint::AfterReserve)?;
        check_failpoint(failpoint, KernelFailpoint::AfterObjects)?;
        check_failpoint(failpoint, KernelFailpoint::AfterBackendPrepare)?;

        let files = context.resources.files();
        let mut state = self.registry().settled().write();
        let mut reservation_wake = None;
        let next = self.retire_thread_in_registry(
            context,
            &mut state,
            ThreadRetirementLane::Host,
            failpoint,
            &mut reservation_wake,
        );
        drop(state);
        let deferred_wake = carrick_core::lifecycle::Lifecycle::take_exit_reservation_wake(
            &*context.lifecycle_page(),
        );
        if let Some(notification) = reservation_wake.or(deferred_wake) {
            let _ = crate::el1_zone::wake_exit_wait_channel(notification.mm, notification.address);
        }
        let next = next?;
        self.finish_thread_retirement(context, &files);
        Ok(next)
    }

    /// The one graph retirement body for a host exit or a settled EL1 exit.
    pub(in crate::kernel) fn retire_thread_in_registry(
        &self,
        context: &KernelContext,
        state: &mut parking_lot::RwLockWriteGuard<'_, RegistryState>,
        mut lane: ThreadRetirementLane,
        failpoint: Option<KernelFailpoint>,
        reservation_wake: &mut Option<carrick_core::terminal::TerminalNotification>,
    ) -> Result<TaskRevision, KernelOperationError> {
        if state
            .reservations
            .get(&context.task.key().id)
            .is_some_and(|reservation| !reservation.permits_nonfinal_thread_exit())
        {
            return Err(KernelOperationError::TaskBusy(context.task.key().id));
        }
        let record = state
            .tasks
            .get(&context.task.key().id)
            .ok_or(KernelOperationError::ParentExited)?;
        if record.task.key() != context.task.key() {
            return Err(KernelOperationError::ParentExited);
        }
        // Whether this exit is the process's last is the lifecycle page's
        // verdict (the neutral owner's membership floor, reserved below),
        // never this graph's own thread count: a ring birth on a ring-stocked
        // page is a live member the host graph never folds (#4114 option A,
        // #4124). The exact-thread check follows.
        let tid = context.thread.key().tid;
        if context.task.thread(tid).is_none_or(|thread| {
            thread.key() != context.thread.key() || !Arc::ptr_eq(&thread, &context.thread)
        }) || !record.thread_claims.contains_key(&tid)
        {
            return Err(KernelOperationError::UnknownThread(tid));
        }
        check_failpoint(failpoint, KernelFailpoint::BeforePublish)?;
        // The page can lead the graph while an in-zone sibling exit awaits
        // settlement. Reserve this host member's nonfinality from the page
        // before changing either graph membership or the published ABI entry.
        let control_lease = context.thread.control_lease();
        let lifecycle = control_lease.lifecycle();
        let mut live_membership = if matches!(lane, ThreadRetirementLane::ExitedInZone { .. }) {
            None
        } else {
            Some(
                carrick_core::terminal::reserve_host_thread_exit_membership(
                    &*lifecycle,
                    context.thread.control_slot(),
                )
                .map_err(|error| match error {
                    carrick_core::lifecycle::MemberMembershipError::Floor => {
                        KernelOperationError::LastThreadRequiresTaskExit(tid)
                    }
                    _ => KernelOperationError::LifecycleAdmissionBusy(context.task.key().id),
                })?,
            )
        };
        check_failpoint(failpoint, KernelFailpoint::AfterMembershipReserve)?;
        if matches!(lane, ThreadRetirementLane::Host) {
            self.registry()
                .thread_ledger()
                .reserve_native_reap()
                .map_err(|_| KernelOperationError::RetiredThreadCapacity(1))?;
            if let Some(owned) = record.thread_pool.take_published(context.thread.key()) {
                lane = ThreadRetirementLane::HostAdopted(owned);
            }
        }
        let next = match &mut lane {
            ThreadRetirementLane::Host => next_revision(&record.task, record.revision)?,
            ThreadRetirementLane::HostAdopted(owned) => record
                .task
                .consume_reserved_revision(&mut owned.revisions, record.revision),
            ThreadRetirementLane::ExitedInZone { revisions, .. } => record
                .task
                .consume_reserved_revision(revisions, record.revision),
        };
        let membership_revision = state
            .reservations
            .get(&context.task.key().id)
            .map(|reservation| {
                reservation.prepare_membership_revision(record.task.key(), record.revision, next)
            })
            .transpose()?
            .flatten();
        if matches!(lane, ThreadRetirementLane::Host) {
            state
                .retired_threads
                .try_reserve_exact(1)
                .map_err(|_| KernelOperationError::RetiredThreadCapacity(1))?;
        }

        // Every fallible reservation is complete. Commit exact terminal intent
        // before graph removal can drop a kernel-owned ZoneWait and free the
        // continuation an already queued executor is about to restore.
        live_membership = live_membership
            .map(|membership| membership.commit_zone_retirement(&state.retiring_capability()));
        let thread = context
            .task
            .retire_thread(context.thread.key())
            .ok_or(KernelOperationError::UnknownThread(tid))?;
        if matches!(lane, ThreadRetirementLane::ExitedInZone { .. }) {
            thread
                .child_tid_cleared_in_zone
                .store(true, std::sync::atomic::Ordering::Release);
        }
        let record = state
            .tasks
            .get_mut(&context.task.key().id)
            .ok_or(KernelOperationError::ParentExited)?;
        let claim = record
            .thread_claims
            .remove(&tid)
            .ok_or(KernelOperationError::UnknownThread(tid))?;
        if let Some(membership_revision) = membership_revision {
            membership_revision.publish();
        }
        record.revision = next;
        if tid == LinuxTid::for_task_leader(context.task.key().id) {
            record.dead_leader = Some(RetiredThreadRecord {
                _key: thread.key(),
                _task: thread.task_key(),
                thread: Arc::downgrade(&thread),
                _claim: claim,
            });
        } else {
            let retired = RetiredThreadRecord {
                _key: thread.key(),
                _task: thread.task_key(),
                thread: Arc::downgrade(&thread),
                _claim: claim,
            };
            match lane {
                ThreadRetirementLane::Host => state.retired_threads.push(retired),
                ThreadRetirementLane::HostAdopted(owned) => {
                    let ticket = live_membership
                        .take()
                        .unwrap_or_else(|| {
                            carrick_fatal!(
                                "kernel::thread_retirement",
                                "host retirement lost membership custody"
                            )
                        })
                        .retire_published_with_wake(
                            owned.entry,
                            &*owned.control,
                            &state.retiring_capability(),
                            reservation_wake,
                        )
                        .unwrap_or_else(|error| {
                            carrick_fatal!(
                                "kernel::thread_retirement",
                                "host retirement lost exact ABI custody: {error:?}"
                            )
                        });
                    if let Some(ticket) = ticket {
                        self.registry()
                            .thread_ledger()
                            .defer_native_reap(ticket, owned.control.clone());
                    }
                    state.retired_threads.push_reserved(owned.storage, retired);
                }
                ThreadRetirementLane::ExitedInZone { storage, .. } => {
                    state.retired_threads.push_reserved(storage, retired)
                }
            }
        }
        if let Some(membership) = live_membership {
            membership.publish();
        }
        Ok(next)
    }

    pub(in crate::kernel) fn finish_thread_retirement(
        &self,
        context: &KernelContext,
        files: &Arc<FileTable>,
    ) {
        let tid = context.thread().key().tid;
        // A pending process-directed signal this thread was to receive goes to
        // a sibling now: wake them so a parked wait re-examines the queue.
        if context.shared().pending_signals().received_by(
            tid,
            LinuxTid::for_task_leader(context.task.key().id),
            carrick_abi::SigSet::EMPTY.complement(),
        ) {
            context.task.wake();
        }
        if tid != LinuxTid::for_task_leader(context.task.key().id)
            && let Some(region) = context.task.pid_ns_region()
        {
            let internal = u32::try_from(tid.raw()).unwrap_or_else(|_| {
                carrick_fatal!(
                    "kernel::thread_retirement",
                    "tid exceeds u32 in exit_thread"
                );
            });
            if !region.unregister_reaped(internal) {
                carrick_fatal!(
                    "kernel::thread_retirement",
                    "failed to unregister reaped thread in exit_thread"
                );
            }
        }
        self.retire_file_table_if_unreferenced(files);
    }

    /// Reserve every task identity and revision touched by exit publication.
    /// The backend may stop the task's vCPUs after this succeeds, but irreversible
    /// address-space/ASID retirement follows `PreparedTaskExit::commit`: a rare
    /// allocator abort must never leave a discoverable task without its backend.
    /// Dropping the token restores mutator access without changing task lifecycle
    /// or graph membership.
    pub fn prepare_task_exit(
        self: &Arc<Self>,
        task_id: TaskId,
        status: LinuxWaitStatus,
        failpoint: Option<KernelFailpoint>,
    ) -> Result<PreparedTaskExit, KernelOperationError> {
        let task = self
            .registry()
            .settled()
            .read()
            .tasks
            .get(&task_id)
            .map(|record| record.task.key())
            .ok_or(KernelOperationError::UnknownTask(task_id))?;
        self.prepare_task_exit_key(task, status, failpoint)
    }

    pub fn prepare_task_exit_key(
        self: &Arc<Self>,
        task_key: TaskKey,
        status: LinuxWaitStatus,
        failpoint: Option<KernelFailpoint>,
    ) -> Result<PreparedTaskExit, KernelOperationError> {
        self.prepare_task_exit_key_for_adopter(task_key, status, None, failpoint)
    }

    /// Reserve an exit that reparents the task's children to one exact live
    /// ancestor instead of the run root. Linux child subreapers use this path:
    /// the dispatcher supplies the nearest inherited subreaper as a generation-
    /// authenticated [`TaskKey`], and the same topology transaction reserves it
    /// with the exiting task and every child.
    pub fn prepare_task_exit_key_with_adopter(
        self: &Arc<Self>,
        task_key: TaskKey,
        status: LinuxWaitStatus,
        adopter: TaskKey,
        failpoint: Option<KernelFailpoint>,
    ) -> Result<PreparedTaskExit, KernelOperationError> {
        self.prepare_task_exit_key_for_adopter(task_key, status, Some(adopter), failpoint)
    }

    fn prepare_task_exit_key_for_adopter(
        self: &Arc<Self>,
        task_key: TaskKey,
        status: LinuxWaitStatus,
        explicit_adopter: Option<TaskKey>,
        failpoint: Option<KernelFailpoint>,
    ) -> Result<PreparedTaskExit, KernelOperationError> {
        self.sweep_retired_threads();
        let task_id = task_key.id;
        let transaction = self.object_ids().transaction_id()?;
        let mut state = self.registry().settled().write();
        let topology = state.prepare_exit_topology(task_key, explicit_adopter)?;
        let task_record = state
            .tasks
            .get(&task_id)
            .ok_or(KernelOperationError::UnknownTask(task_id))?;
        let task = Arc::clone(&task_record.task);
        let diagnostic_name = task_record.diagnostic_name.clone();
        let namespace_process_group = state
            .process_groups
            .get(&task.process_group())
            .filter(|group| group.container == task.container().id())
            .map(|group| group.namespace_id)
            .ok_or(KernelOperationError::ExitTopologyChanged(task_id))?;
        let namespace_session = state
            .sessions
            .get(&task.session())
            .filter(|session| session.container == task.container().id())
            .map(|session| session.namespace_id)
            .ok_or(KernelOperationError::ExitTopologyChanged(task_id))?;
        let registry_zombie = crate::kernel::objects::process::capture_zombie(
            &task,
            status,
            diagnostic_name,
            namespace_process_group,
            namespace_session,
        );
        let result_zombie = registry_zombie.clone();
        let identity = super::identity::TaskIdentity::of(&task);
        let reservation =
            TaskSetReservation::acquired_exit(self, &mut state, &topology, transaction)?;
        drop(state);
        check_failpoint(failpoint, KernelFailpoint::AfterReserve)?;
        check_failpoint(failpoint, KernelFailpoint::AfterObjects)?;
        check_failpoint(failpoint, KernelFailpoint::AfterBackendPrepare)?;
        check_failpoint(failpoint, KernelFailpoint::BeforePublish)?;
        Ok(PreparedTaskExit {
            reservation,
            task: task_key,
            topology,
            registry_zombie,
            result_zombie,
            identity,
        })
    }

    /// Publish a prepared task exit after vCPU drain and before irreversible
    /// backend retirement. All expected operational failure is resolved by
    /// `prepare_task_exit`; errors here denote an internal breach of the
    /// reservation contract, not a guest-visible retry condition.
    pub(crate) fn commit_task_exit(
        self: &Arc<Self>,
        prepared: PreparedTaskExit,
    ) -> Result<Zombie, KernelOperationError> {
        self.commit_task_exit_notifying(prepared, |_| {})
    }

    pub(crate) fn commit_task_exit_notifying(
        self: &Arc<Self>,
        prepared: PreparedTaskExit,
        notify_parent: impl FnOnce(Option<TaskKey>),
    ) -> Result<Zombie, KernelOperationError> {
        self.retire_task_exit_notifying(prepared, notify_parent)?
            .publish()
    }

    fn retire_task_exit_notifying<F: FnOnce(Option<TaskKey>)>(
        self: &Arc<Self>,
        mut prepared: PreparedTaskExit,
        notify_parent: F,
    ) -> Result<
        RetiredTaskExit<impl FnOnce() -> Result<Zombie, KernelOperationError> + use<F>>,
        KernelOperationError,
    > {
        // Read before the zombie is moved into the registry below: the auditor
        // is told who will consume it, and that judgement belongs to the same
        // reserved snapshot that chose the adopter.
        let zombie_reaper = prepared.zombie_reaper();
        let mut state = self.registry().settled().write();
        prepared.reservation.validate(&state)?;
        let Some(exiting_record) = state.tasks.get(&prepared.task.id) else {
            return Err(KernelOperationError::ExitTopologyChanged(prepared.task.id));
        };
        if exiting_record.task.lifecycle() != TaskLifecycle::Live {
            return Err(KernelOperationError::ExitTopologyChanged(prepared.task.id));
        }
        let own_tracer = exiting_record.task.ptrace_tracer();
        let mut effects = state.begin_exit_effects(
            prepared.task,
            &prepared.topology,
            &prepared.reservation.permit,
        )?;
        // ptrace(2): a tracer's exit detaches every tracee it still owns, and
        // a detached stopped tracee resumes. Capture the tracer key before
        // `begin_exit` clears this task's own tracee-side record so the tracer
        // can drop its index entry and re-evaluate a wait on this task.
        let mut released_tracees = Vec::new();
        for tracee_key in exiting_record.task.take_ptrace_tracees() {
            if let Some(tracee) = state
                .tasks
                .get(&tracee_key.id)
                .filter(|record| record.task.key() == tracee_key)
                .map(|record| Arc::clone(&record.task))
                && tracee.detach_from_ptrace(prepared.task)
            {
                released_tracees.push(tracee);
            }
        }
        let own_tracer = own_tracer.and_then(|key| {
            state
                .tasks
                .get(&key.id)
                .filter(|record| record.task.key() == key)
                .map(|record| Arc::clone(&record.task))
        });
        if let Some(tracer) = &own_tracer {
            tracer.remove_ptrace_tracee(prepared.task);
        }
        let exiting_file_tables = effects.take_resources().unwrap_or_default();

        let record = state
            .tasks
            .remove(&prepared.task.id)
            .ok_or(KernelOperationError::ExitTopologyChanged(prepared.task.id))?;
        let TaskRecord {
            task,
            revision: _,
            task_claim,
            thread_claims,
            dead_leader,
            vfork_release,
            has_execed: _,
            diagnostic_name: _,
            thread_pool: _,
        } = record;
        let leader_tid = LinuxTid::for_task_leader(task.key().id);
        let pid_region = task.pid_ns_region();
        let mut retired_secondary_namespace_tids = Vec::new();
        for (tid, claim) in thread_claims {
            if tid != leader_tid {
                retired_secondary_namespace_tids.push(u32::try_from(tid.raw()).unwrap_or_else(
                    |_| {
                        carrick_fatal!(
                            "kernel::task_exit_identity",
                            "secondary tid exceeds u32 in commit_task_exit_notifying"
                        );
                    },
                ));
            }
            if let Some(thread) = task.thread(tid) {
                state
                    .retired_threads
                    .push(crate::kernel::core::RetiredThreadRecord {
                        _key: thread.key(),
                        _task: thread.task_key(),
                        thread: Arc::downgrade(&thread),
                        _claim: claim,
                    });
            }
        }
        if let Some(dead_leader) = dead_leader {
            state.retired_threads.push(dead_leader);
        }

        state.publish_exit_topology(&mut prepared.topology);

        state.retiring_tasks.insert(
            prepared.task.id,
            RetiringTaskRecord {
                task: Arc::clone(&task),
                observation: prepared.registry_zombie.clone(),
            },
        );
        drop(state);
        // Process exit deletes its POSIX timers (timer_create(2)). The task
        // left the live set above, so no later timer_create can regrow its
        // table; outside the registry lock, because retirement waits out an
        // in-flight delivery, which posts a signal.
        self.retire_posix_timers(prepared.task);
        let kernel = Arc::clone(self);
        Ok(RetiredTaskExit {
            publish: Some(move || {
                let publication_failed =
                    |reason| -> ! { carrick_fatal!("kernel::task_exit_publication", "{}", reason) };
                let mut state = kernel.registry().settled().write();
                // Include observers registered during the prepared clear;
                // detach this exact generation before the zombie is visible.
                let subscribers = kernel.exit_subscribers.take(prepared.task);
                let (retiring, _autoreaped_receipt) = state
                    .publish_exit_receipt(
                        prepared.task,
                        &mut prepared.topology,
                        ZombieRecord {
                            zombie: prepared.registry_zombie,
                            _task_claim: task_claim,
                            autoreap: None,
                        },
                        task.process_group(),
                        task.session(),
                    )
                    .and_then(|retiring| {
                        // This closure runs after the host MM clear completes.
                        let autoreaped_receipt = state.complete_exit_autoreap(prepared.task)?;
                        Ok((retiring, autoreaped_receipt))
                    })
                    .unwrap_or_else(|_| {
                        publication_failed("retired task publication lost its exact incarnation")
                    });
                drop(retiring);
                let pending_publication = prepared.reservation.commit(&mut state)?;
                drop(state);
                let released = pending_publication.publish();

                if let Some(parent_key) = prepared.topology.autoreap_parent() {
                    kernel.auditors().reaped(parent_key, prepared.task);
                } else {
                    kernel
                        .auditors()
                        .zombie_created(prepared.task, zombie_reaper);
                }
                let graph_empty = {
                    let state = kernel.registry().settled().read();
                    state.tasks.is_empty() && state.retiring_tasks.is_empty()
                };
                if graph_empty {
                    kernel
                        .auditors()
                        .process_graph_empty(kernel.unpublished_jobs());
                }
                if let Some(region) = pid_region {
                    for tid in retired_secondary_namespace_tids {
                        if !region.unregister_reaped(tid) {
                            carrick_fatal!(
                                "kernel::task_exit_identity",
                                "failed to unregister reaped secondary thread"
                            );
                        }
                    }
                    if prepared.topology.autoreap_parent().is_some() {
                        let leader_tid =
                            u32::try_from(prepared.task.id.raw()).unwrap_or_else(|_| {
                                carrick_fatal!(
                                    "kernel::task_exit_identity",
                                    "leader tid exceeds u32 in commit_task_exit_notifying"
                                );
                            });
                        if !region.unregister_reaped(leader_tid) {
                            carrick_fatal!(
                                "kernel::task_exit_identity",
                                "failed to unregister reaped leader thread"
                            );
                        }
                    }
                }
                // Cancellation can wake a host waiter, whose callback may re-enter the
                // registry. Never invoke it while holding the topology write lock.
                let parent_permit = effects
                    .after_release(released)?
                    .map_members(|member| HostExitMemberWithRegistry {
                        member,
                        registry: kernel.registry(),
                    })
                    .cancel_members(|thread| {
                        let _ = thread.member.0.cancel_kernel_owned_continuation(
                            crate::kernel::continuation::CancellationCause::ProcessExit,
                        );
                    })
                    .unwrap_or_else(|_| {
                        publication_failed("committed process member lost terminal custody")
                    });
                // Queue the parent's exit notification after the exit reservation is
                // committed. If notify_parent ran before commit, a parent that woke
                // immediately would see TaskBusy in wait_child_matching and park in
                // BlockedContinuation having already consumed this exit's wake edge,
                // wedging forever.
                let parent_target = {
                    let state = kernel.registry().settled().read();
                    state.select_exit_parent(&parent_permit)
                };
                if let Some(target) = parent_target {
                    let notification = target.prepare();
                    let posted = notification.signal.is_some_and(|signal| {
                        let siginfo = exit_siginfo_for_zombie(&prepared.result_zombie);
                        kernel.post_signal_to_task_key(notification.parent, signal, siginfo)
                    });
                    if !posted {
                        notification.payload.0.wake();
                    }
                }
                notify_parent(parent_permit.parent());
                for tracee in released_tracees {
                    tracee.wake();
                }
                if let Some(tracer) = own_tracer {
                    tracer.wake();
                }
                for files in &exiting_file_tables {
                    kernel.retire_file_table_if_unreferenced(files);
                }
                if let Some(release) = vfork_release {
                    release.release(VforkReleaseReason::Exit);
                }
                for subscriber in subscribers
                    .into_iter()
                    .filter_map(|subscriber| subscriber.upgrade())
                {
                    subscriber.publish_exit(prepared.result_zombie.status);
                }
                Ok(prepared.result_zombie)
            }),
        })
    }

    /// Convenience path for model callers without an external backend teardown.
    pub fn exit_task(
        self: &Arc<Self>,
        task_id: TaskId,
        status: LinuxWaitStatus,
        failpoint: Option<KernelFailpoint>,
    ) -> Result<Zombie, KernelOperationError> {
        self.prepare_task_exit(task_id, status, failpoint)?.commit()
    }

    /// Publish terminal state for one exact task generation, waiting on the
    /// Kernel's reservation-change event for transient fork/exec/exit overlap.
    /// Re-observation of the same exact zombie is idempotent; a reused numeric
    /// PID with another serial is never mutated.
    pub fn exit_task_key_eventually(
        self: &Arc<Self>,
        task: TaskKey,
        status: LinuxWaitStatus,
    ) -> Result<Zombie, KernelOperationError> {
        self.exit_task_key_eventually_for_adopter(task, status, None)
    }

    /// Publish terminal state and reparent children to one exact live ancestor,
    /// waiting through overlapping topology reservations just like the default
    /// run-root adoption path.
    pub fn exit_task_key_eventually_with_adopter(
        self: &Arc<Self>,
        task: TaskKey,
        status: LinuxWaitStatus,
        adopter: TaskKey,
    ) -> Result<Zombie, KernelOperationError> {
        self.exit_task_key_eventually_for_adopter(task, status, Some(adopter))
    }

    fn exit_task_key_eventually_for_adopter(
        self: &Arc<Self>,
        task: TaskKey,
        status: LinuxWaitStatus,
        adopter: Option<TaskKey>,
    ) -> Result<Zombie, KernelOperationError> {
        self.exit_task_key_eventually_for_adopter_notifying(task, status, adopter, |_| {})
    }

    /// Publish terminal state while queueing the exact parent's notification
    /// after committing the exit reservation.
    pub fn exit_task_key_eventually_notifying(
        self: &Arc<Self>,
        task: TaskKey,
        status: LinuxWaitStatus,
        adopter: Option<TaskKey>,
        notify_parent: impl FnOnce(Option<TaskKey>),
    ) -> Result<Zombie, KernelOperationError> {
        self.exit_task_key_eventually_for_adopter_notifying(task, status, adopter, notify_parent)
    }

    fn exit_task_key_eventually_for_adopter_notifying(
        self: &Arc<Self>,
        task: TaskKey,
        status: LinuxWaitStatus,
        adopter: Option<TaskKey>,
        notify_parent: impl FnOnce(Option<TaskKey>),
    ) -> Result<Zombie, KernelOperationError> {
        let mut notify_parent = Some(notify_parent);
        loop {
            let observed = self.reservation_epoch();
            match self.prepare_task_exit_key_for_adopter(task, status, adopter, None) {
                Ok(prepared) => {
                    let Some(notify_parent) = notify_parent.take() else {
                        return Err(KernelOperationError::StaleReservation);
                    };
                    return prepared.commit_notifying(notify_parent);
                }
                Err(KernelOperationError::TaskBusy(_)) => {
                    self.wait_for_reservation_change(observed);
                }
                Err(KernelOperationError::UnknownTask(_)) => {
                    let state = self.registry().settled().read();
                    if let Some(record) = state
                        .zombies
                        .get(&task.id)
                        .filter(|record| record.zombie.key == task)
                    {
                        return Ok(record.zombie.clone());
                    }
                    if state
                        .tasks
                        .get(&task.id)
                        .is_some_and(|record| record.task.key() != task)
                        || state
                            .zombies
                            .get(&task.id)
                            .is_some_and(|record| record.zombie.key != task)
                    {
                        return Err(KernelOperationError::StaleTaskGeneration(task.id));
                    }
                    return Err(KernelOperationError::UnknownTask(task.id));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

fn exit_siginfo_for_zombie(zombie: &Zombie) -> Option<carrick_abi::LinuxSiginfo> {
    let signal = match zombie.exit_signal {
        crate::kernel::ids::ChildExitSignal::None => return None,
        crate::kernel::ids::ChildExitSignal::Signal(signal) => signal,
    };
    let (si_code, si_status) =
        crate::dispatch::proc::hvpatch_waitid_exit_fields(zombie.status.raw(), None);
    let internal_pid = i32::try_from(zombie.namespace_pid).unwrap_or(0);
    Some(carrick_abi::LinuxSiginfo::child_exit(
        signal.raw(),
        internal_pid,
        zombie.ruid.raw(),
        si_code,
        si_status,
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use carrick_abi::LinuxCloneFlags;
    use carrick_hal::ThreadId;

    use super::*;
    use crate::kernel::clone_plan::ClonePlan;
    use crate::kernel::objects::{LinuxWaitStatus, TaskParticipantError};
    use crate::kernel::operations::tests::{CountingExitSubscriber, bootstrap};
    use crate::kernel::operations::{WaitMode, WaitOutcome};

    fn clone_sibling(
        kernel: &Arc<Kernel>,
        leader: &KernelContext,
        registry_id: i32,
    ) -> KernelContext {
        let plan = ClonePlan::from_flags(
            LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
        )
        .expect("thread clone plan");
        kernel
            .clone_thread(
                leader,
                plan,
                ThreadId::synthetic_for_tests(registry_id),
                None,
            )
            .expect("clone sibling")
    }

    #[test]
    fn process_member_terminal_publication_excludes_registry_readers() {
        use carrick_core::lifecycle::{MemberExitKind, recorded_member_exit_kind};
        use carrick_sched_core::process::exit::{
            ExitMember, ExitMemberRetirement, ExitMemberRetirementRefused,
        };
        use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
        struct Observed<'a> {
            member: HostExitMemberWithRegistry<'a>,
            published: &'a SyncSender<()>,
            checked: &'a Receiver<()>,
        }
        impl ExitMember for Observed<'_> {
            fn exit_task(&self) -> TaskKey {
                self.member.member.0.task_key()
            }
            fn commit_terminal_retirement(
                &self,
                retirement: ExitMemberRetirement,
            ) -> Result<(), ExitMemberRetirementRefused> {
                self.member.commit_with_observer(retirement, || {
                    self.published.send(()).unwrap();
                    self.checked
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                })
            }
        }
        let (kernel, leader) = bootstrap(19_431);
        let sibling = clone_sibling(&kernel, &leader, 19_432);
        assert!(leader.exact_thread_is_live() && sibling.exact_thread_is_live());
        let mut prepared = kernel
            .prepare_task_exit_key(
                leader.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap();
        let mut state = kernel.registry().settled().write();
        let effects = state
            .begin_exit_effects(
                prepared.task,
                &prepared.topology,
                &prepared.reservation.permit,
            )
            .unwrap();
        let release = prepared.reservation.commit(&mut state).unwrap();
        drop(state);
        let ready = effects.after_release(release.publish()).unwrap();
        let (published, publication) = sync_channel(1);
        let (checked, checks) = sync_channel(1);
        std::thread::scope(|scope| {
            let observed_kernel = &kernel;
            let observed_leader = &leader;
            let observed_sibling = &sibling;
            let reader = scope.spawn(move || {
                for _ in 0..2 {
                    publication
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                    assert!(
                        !observed_kernel.registry().test_reader_can_enter(),
                        "terminal retirement published outside the registry write lock"
                    );
                    let kinds = [observed_leader, observed_sibling]
                        .map(|ctx| recorded_member_exit_kind(ctx.thread().control_slot(), None));
                    assert!(kinds.contains(&MemberExitKind::HostRetiring));
                    checked.send(()).unwrap();
                }
            });
            ready
                .map_members(|member| Observed {
                    member: HostExitMemberWithRegistry {
                        member,
                        registry: kernel.registry(),
                    },
                    published: &published,
                    checked: &checks,
                })
                .cancel_members(|_| {
                    // Cancellation callbacks may reenter the registry. The short
                    // publication guard must already be gone.
                    assert!(kernel.registry().test_reader_can_enter());
                })
                .unwrap();
            reader.join().unwrap();
        });
    }

    #[test]
    fn retired_task_holds_wait_vfork_and_subscribers_until_terminal_clear_publication() {
        use std::sync::atomic::AtomicBool;
        let (kernel, root) = bootstrap(19_401);
        let published = kernel
            .reserve_fork(
                &root,
                ClonePlan::from_flags(LinuxCloneFlags::VM | LinuxCloneFlags::VFORK).unwrap(),
                "unpublished terminal clear".to_owned(),
                None,
            )
            .unwrap()
            .prepare_reference(ThreadId::synthetic_for_tests(19_402))
            .unwrap()
            .commit()
            .unwrap();
        let (child, vfork) = published.into_parts().unwrap();
        let vfork = vfork.unwrap();
        assert!(Arc::ptr_eq(&root.shared().mm(), &child.shared().mm()));
        let subscriber = Arc::new(CountingExitSubscriber::default());
        kernel.register_task_exit_subscriber(child.task().key().id, &subscriber);
        let cleared = AtomicBool::new(false);
        let notified = AtomicBool::new(false);
        let retired = kernel
            .prepare_task_exit_key(
                child.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap()
            .retire_notifying(|_| {
                assert!(
                    cleared.load(Ordering::Acquire),
                    "parent observed exit before clear-child-tid committed"
                );
                notified.store(true, Ordering::Release);
            })
            .unwrap();
        assert!(!kernel.task_key_is_live(child.task().key()));
        assert_eq!(vfork.released_reason(), None);
        assert_eq!(subscriber.0.load(Ordering::Acquire), 0);
        assert!(!notified.load(Ordering::Acquire));
        let late_subscriber = Arc::new(CountingExitSubscriber::default());
        assert_eq!(
            kernel.register_task_exit_subscriber(child.task().key().id, &late_subscriber),
            Some(child.task().key())
        );
        assert_eq!(late_subscriber.0.load(Ordering::Acquire), 0);
        assert!(kernel.task_exists(child.task().key().id));
        assert_eq!(
            kernel
                .registry()
                .exited_process(child.task().key().id)
                .unwrap()
                .key,
            child.task().key()
        );
        assert!(
            kernel
                .registry()
                .exited_processes_for_container(child.task().container().id())
                .iter()
                .any(|exit| exit.key == child.task().key())
        );
        assert_eq!(
            kernel
                .process_identity(child.task().key().id)
                .unwrap()
                .state,
            crate::kernel::ProcessState::Zombie
        );
        kernel.validate_invariants().unwrap();
        assert!(matches!(
            kernel.prepare_task_exit_key(
                root.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None
            ),
            Err(KernelOperationError::TaskBusy(_))
        ));
        assert!(matches!(
            kernel.retire_container_root(root.task().container().id(), None),
            Err(crate::kernel::KernelError::ContainerBusy(_))
        ));
        for mode in [WaitMode::Observe, WaitMode::Consume] {
            assert!(
                matches!(
                    kernel.wait_child(root.task().key().id, Some(child.task().key().id), mode),
                    Ok(WaitOutcome::StillRunning(_))
                ),
                "wait must retain the unpublished child until clear publication"
            );
        }
        cleared.store(true, Ordering::Release);
        retired.publish().unwrap();
        assert!(notified.load(Ordering::Acquire));
        assert_eq!(vfork.released_reason(), Some(VforkReleaseReason::Exit));
        assert_eq!(subscriber.0.load(Ordering::Acquire), 1);
        assert_eq!(late_subscriber.0.load(Ordering::Acquire), 1);
        drop(
            kernel
                .prepare_task_exit_key(
                    root.task().key(),
                    LinuxWaitStatus::from_wait_encoding(0),
                    None,
                )
                .unwrap(),
        );
        assert!(matches!(
            kernel.wait_child(
                root.task().key().id,
                Some(child.task().key().id),
                WaitMode::Consume
            ),
            Ok(WaitOutcome::Exited(_))
        ));
        kernel.validate_invariants().unwrap();
    }

    #[test]
    fn task_mints_distinct_fork_and_crash_sibling_witnesses() {
        let (kernel, leader) = bootstrap(19_410);
        let sibling = clone_sibling(&kernel, &leader, 19_411);
        let second_sibling = clone_sibling(&kernel, &leader, 19_412);

        let fork = leader
            .task()
            .fork_barrier_participants(leader.thread().key())
            .expect("exact fork owner");
        let crash = leader
            .task()
            .crash_barrier_participants(leader.thread().key())
            .expect("exact crash owner");

        assert!(fork.requires_quiesce());
        assert!(fork.contains_sibling(sibling.thread().key()));
        assert!(fork.contains_sibling(second_sibling.thread().key()));
        assert_eq!(fork.initial_sibling_count_for_probe(), 2);
        assert!(crash.requires_quiesce());
        assert!(crash.contains_sibling(sibling.thread().key()));
        assert!(crash.contains_sibling(second_sibling.thread().key()));
        assert_eq!(
            leader
                .task()
                .core_note_participants()
                .required_note_count_for_probe(),
            3
        );
    }

    #[test]
    fn task_participant_witness_rejects_a_stale_exact_owner() {
        let (kernel, leader) = bootstrap(19_420);
        let sibling = clone_sibling(&kernel, &leader, 19_421);
        kernel.exit_thread(&sibling, None).expect("retire sibling");

        assert!(matches!(
            leader
                .task()
                .fork_barrier_participants(sibling.thread().key()),
            Err(TaskParticipantError::UnknownThread { .. })
        ));
    }

    #[test]
    fn host_sibling_exit_after_caller_reservation_before_wait_key_releases_membership() {
        use carrick_core::terminal::{Live, Process, TerminalCustody};
        use carrick_el1_abi::Lifecycle;
        use carrick_guest_arch::{
            AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa,
        };
        use carrick_sched_core::process::{TaskId, TaskKey, TaskSerial, TerminationStatus};
        use std::num::{NonZeroI32, NonZeroU64};

        let (kernel, leader) = bootstrap(19_427);
        let sibling = clone_sibling(&kernel, &leader, 19_428);
        let page = leader.lifecycle_page();
        assert!(leader.exact_thread_is_live() && sibling.exact_thread_is_live());
        assert_eq!(page.live(), 2);
        let admission = TerminalCustody::<Process, Live>::close_admission(&*page);
        let _closing = TerminalCustody::<Process, Live>::begin_exit(
            admission,
            TaskKey {
                id: TaskId::from_registry_allocation(NonZeroI32::new(19_427).unwrap()),
                serial: TaskSerial::from_raw_u64(leader.task().key().serial.raw()).unwrap(),
            },
            AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(0x10000)).unwrap(),
                mm: MmGeneration::new(NonZeroU64::new(leader.shared().mm().id().raw()).unwrap()),
                generation: ContextGeneration::new(NonZeroU64::new(1).unwrap()),
            },
            TerminationStatus::exited(0),
        )
        .expect("root reserves its caller before publishing the exit wait key");
        assert_eq!(page.live(), 1);
        assert!(
            page.exit_wait().is_none(),
            "the root has not published its wait key yet"
        );
        kernel
            .exit_thread(&sibling, None)
            .expect("the sibling is nonfinal under the neutral owner's reservation");
        assert_eq!(
            page.live(),
            0,
            "the completed sibling must release its own membership"
        );
        assert!(!sibling.exact_thread_is_live());
        assert!(leader.exact_thread_is_live());
    }

    #[test]
    fn host_exit_observes_page_last_member_before_mutating_graph() {
        use carrick_el1_abi::Lifecycle;

        let (kernel, leader) = bootstrap(19_425);
        let sibling = clone_sibling(&kernel, &leader, 19_426);
        let page = leader.thread().control_lease().lifecycle();
        assert_eq!(page.live(), 2);
        // The zone committed a sibling's live decrement before the host
        // folded that entry into the graph. The host's own exit is now the
        // last live membership even while the graph has two thread records.
        page.try_exit()
            .expect("zone sibling releases its live word");
        assert_eq!(page.live(), 1);
        assert!(matches!(
            kernel.exit_thread(&sibling, None),
            Err(KernelOperationError::LastThreadRequiresTaskExit(tid))
                if tid == sibling.thread().key().tid
        ));
        assert!(sibling.exact_thread_is_live());
        assert_eq!(page.live(), 1);
    }

    #[test]
    fn task_exit_subscribers_observe_live_zombie_and_unknown_targets() {
        let (kernel, root) = bootstrap(75);
        let child = kernel
            .fork_task(
                &root,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
                ThreadId::synthetic_for_tests(9_075),
                "child".to_string(),
                None,
            )
            .expect("child");
        let child_id = child.task.key().id;
        let live = Arc::new(CountingExitSubscriber::default());
        assert!(kernel.task_is_live(child_id));
        assert!(kernel.task_exists(child_id));
        assert_eq!(
            kernel.register_task_exit_subscriber(child_id, &live),
            Some(child.task.key())
        );
        assert_eq!(live.0.load(Ordering::Acquire), 0);

        kernel
            .exit_task(child_id, LinuxWaitStatus::from_wait_encoding(0), None)
            .expect("child exit");
        assert!(!kernel.task_is_live(child_id));
        assert!(kernel.task_exists(child_id));
        assert_eq!(live.0.load(Ordering::Acquire), 1);

        let zombie = Arc::new(CountingExitSubscriber::default());
        assert_eq!(
            kernel.register_task_exit_subscriber(child_id, &zombie),
            Some(child.task.key())
        );
        assert_eq!(zombie.0.load(Ordering::Acquire), 1);
        let unknown = Arc::new(CountingExitSubscriber::default());
        let unknown_id = carrick_personality_linux::identity::task_id_from_linux_pid(9_999)
            .expect("unknown task");
        assert_eq!(
            kernel.register_task_exit_subscriber(unknown_id, &unknown),
            None
        );
        assert_eq!(unknown.0.load(Ordering::Acquire), 0);
    }

    #[test]
    fn child_exit_receipt_uses_parent_committed_during_reservation_wait() {
        let (kernel, root) = bootstrap(77);
        let parent = kernel
            .fork_task(
                &root,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
                ThreadId::synthetic_for_tests(9_078),
                "parent".to_string(),
                None,
            )
            .expect("parent");
        let child = kernel
            .fork_task(
                &parent,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
                ThreadId::synthetic_for_tests(9_079),
                "child".to_string(),
                None,
            )
            .expect("child");
        let prepared_parent = kernel
            .prepare_task_exit_key(
                parent.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .expect("prepare parent exit");
        let exiting_kernel = Arc::clone(&kernel);
        let child_key = child.task().key();
        let child_exit = std::thread::spawn(move || {
            exiting_kernel
                .exit_task_key_eventually(child_key, LinuxWaitStatus::from_wait_encoding(0))
        });
        prepared_parent.commit().expect("commit parent exit");
        let zombie = child_exit
            .join()
            .expect("child exit thread")
            .expect("child exit");
        assert_eq!(zombie.parent, Some(root.task().key()));
        assert_ne!(zombie.parent, Some(parent.task().key()));
    }

    #[test]
    fn a_zombie_left_behind_by_its_namespace_init_names_container_retirement() {
        let (kernel, root) = bootstrap(501);
        let fork_plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let probe = kernel
            .fork_task(
                &root,
                fork_plan,
                ThreadId::synthetic_for_tests(9_501),
                "probe".to_string(),
                None,
            )
            .expect("probe");
        let child = kernel
            .fork_task(
                &probe,
                fork_plan,
                ThreadId::synthetic_for_tests(9_502),
                "child".to_string(),
                None,
            )
            .expect("child");
        let grandchild = kernel
            .fork_task(
                &child,
                fork_plan,
                ThreadId::synthetic_for_tests(9_503),
                "grandchild".to_string(),
                None,
            )
            .expect("grandchild");

        // The child exits first: the grandchild reparents to the namespace
        // init, which is exactly what Linux does and what the probe expects.
        let child_zombie = kernel
            .exit_task_key_eventually(child.task().key(), LinuxWaitStatus::from_wait_encoding(0))
            .expect("child exit");
        assert_eq!(child_zombie.parent, Some(probe.task().key()));
        assert_eq!(grandchild.task().parent(), Some(root.task().key()));

        // A live namespace init adopting an orphan is the reapable case.
        let prepared_probe = kernel
            .prepare_task_exit_key(
                probe.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .expect("prepare probe exit");
        assert_eq!(
            prepared_probe.zombie_reaper(),
            crate::observe::ZombieReaper::Parent(root.task().key())
        );
        prepared_probe.commit().expect("commit probe exit");

        // The namespace init itself has no parent, and nothing inside the
        // namespace could ever have adopted it.
        let prepared_init = kernel
            .prepare_task_exit_key(
                root.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .expect("prepare init exit");
        assert_eq!(
            prepared_init.zombie_reaper(),
            crate::observe::ZombieReaper::ContainerRetirement
        );
        prepared_init.commit().expect("commit init exit");

        // The grandchild outlived the init, so it is parentless too — and is
        // reaped by container retirement, not stranded.
        assert_eq!(grandchild.task().parent(), None);
        let prepared_grandchild = kernel
            .prepare_task_exit_key(
                grandchild.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .expect("prepare grandchild exit");
        assert_eq!(
            prepared_grandchild.zombie_reaper(),
            crate::observe::ZombieReaper::ContainerRetirement
        );
        let grandchild_zombie = prepared_grandchild
            .commit()
            .expect("commit grandchild exit");
        assert_eq!(grandchild_zombie.parent, None);
    }

    #[test]
    fn explicit_subreaper_adopts_orphans_at_exit_publication() {
        let (kernel, root) = bootstrap(78);
        let fork_plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let subreaper = kernel
            .fork_task(
                &root,
                fork_plan,
                ThreadId::synthetic_for_tests(9_080),
                "subreaper".to_string(),
                None,
            )
            .expect("subreaper");
        let parent = kernel
            .fork_task(
                &subreaper,
                fork_plan,
                ThreadId::synthetic_for_tests(9_081),
                "parent".to_string(),
                None,
            )
            .expect("parent");
        let child = kernel
            .fork_task(
                &parent,
                fork_plan,
                ThreadId::synthetic_for_tests(9_082),
                "orphan".to_string(),
                None,
            )
            .expect("orphan");

        let zombie = kernel
            .exit_task_key_eventually_with_adopter(
                parent.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                subreaper.task().key(),
            )
            .expect("parent exit through exact subreaper");

        assert_eq!(zombie.parent, Some(subreaper.task().key()));
        assert_eq!(child.task().parent(), Some(subreaper.task().key()));
        assert_eq!(kernel.validate_invariants(), Ok(()));
    }

    #[test]
    fn exit_notification_runs_after_reservation_release() {
        let (kernel, root) = bootstrap(79);
        let child = kernel
            .fork_task(
                &root,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
                ThreadId::synthetic_for_tests(9_083),
                "signal-before-wait".to_string(),
                None,
            )
            .expect("child");
        let hook_epoch = std::sync::atomic::AtomicU64::new(0);

        kernel
            .exit_task_key_eventually_notifying(
                child.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
                |parent| {
                    assert_eq!(parent, Some(root.task().key()));
                    hook_epoch.store(kernel.reservation_epoch(), Ordering::Release);
                },
            )
            .expect("child exit");

        assert_ne!(hook_epoch.load(Ordering::Acquire), 0);
        assert_eq!(
            kernel.reservation_epoch(),
            hook_epoch.load(Ordering::Acquire),
            "parent notification hook must run after the exit reservation is committed",
        );
    }

    #[test]
    fn root_exit_before_descendant_exit_allows_orphan_teardown() {
        let (kernel, root) = bootstrap(78);
        let child = kernel
            .fork_task(
                &root,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
                ThreadId::synthetic_for_tests(9_080),
                "root-orphan".to_string(),
                None,
            )
            .expect("child");

        let root_zombie = kernel
            .exit_task_key_eventually(root.task().key(), LinuxWaitStatus::from_wait_encoding(0))
            .expect("root exit");
        assert_eq!(root_zombie.parent, None);
        assert_eq!(child.task().parent(), None);

        let child_zombie = kernel
            .exit_task_key_eventually(child.task().key(), LinuxWaitStatus::from_wait_encoding(0))
            .expect("orphan exit after root");
        assert_eq!(child_zombie.parent, None);
    }

    #[test]
    fn childless_exit_does_not_reserve_the_root_adopter() {
        let (kernel, root) = bootstrap(339);
        let plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let leaf = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(3391),
                "leaf".to_string(),
                None,
            )
            .expect("leaf child");
        let middle = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(3392),
                "middle".to_string(),
                None,
            )
            .expect("middle child");
        let _grandchild = kernel
            .fork_task(
                &middle,
                plan,
                ThreadId::synthetic_for_tests(3393),
                "grandchild".to_string(),
                None,
            )
            .expect("grandchild");

        // Root is mid-fork: its task is reserved by the in-flight operation.
        let in_flight = kernel
            .reserve_fork(&root, plan, "in-flight root fork".to_string(), None)
            .expect("root fork reservation");

        let leaf_exit = kernel
            .prepare_task_exit_key(
                leaf.task.key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .expect("a childless exit needs no adopter and must not wait on root");
        drop(leaf_exit);

        assert!(
            matches!(
                kernel.prepare_task_exit_key(
                    middle.task.key(),
                    LinuxWaitStatus::from_wait_encoding(0),
                    None,
                ),
                Err(KernelOperationError::TaskBusy(id)) if id == root.task.key().id
            ),
            "an exit that reparents children still reserves the adopter"
        );
        drop(in_flight);
    }

    #[test]
    fn exact_generation_exit_waits_for_reservation_release_and_is_idempotent() {
        let (kernel, root) = bootstrap(336);
        let task = root.task().key();
        let prepared_fork = kernel
            .reserve_fork(
                &root,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).unwrap(),
                "reservation holder".to_owned(),
                None,
            )
            .unwrap()
            .prepare_reference(ThreadId::synthetic_for_tests(337))
            .unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        let exiting = Arc::clone(&kernel);
        let handle = std::thread::spawn(move || {
            let result = exiting
                .exit_task_key_eventually(task, LinuxWaitStatus::from_wait_encoding(17 << 8));
            done_tx.send(result).unwrap();
        });
        kernel.wait_for_reservation_waiter_for_tests();
        assert!(matches!(
            done_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));

        drop(prepared_fork);
        let zombie = done_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("reservation release wakes terminal retry")
            .expect("exact-generation exit succeeds");
        handle.join().unwrap();
        assert_eq!(zombie.key, task);
        assert_eq!(zombie.status.raw(), 17 << 8);

        let repeated = kernel
            .exit_task_key_eventually(task, LinuxWaitStatus::from_wait_encoding(99 << 8))
            .expect("exact zombie makes repeated cleanup idempotent");
        assert_eq!(repeated.key, task);
        assert_eq!(repeated.status.raw(), 17 << 8);
    }

    #[test]
    fn prepared_task_exit_reserves_affected_graph_and_drop_unlocks_it() {
        let (kernel, root) = bootstrap(340);
        let plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let parent = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(341),
                "parent".to_owned(),
                None,
            )
            .expect("parent");
        let live_child = kernel
            .fork_task(
                &parent,
                plan,
                ThreadId::synthetic_for_tests(342),
                "live child".to_owned(),
                None,
            )
            .expect("live child");
        let refreshed_parent = kernel
            .context(parent.task.key().id, parent.thread.key().tid)
            .expect("refreshed parent");
        let zombie_child = kernel
            .fork_task(
                &refreshed_parent,
                plan,
                ThreadId::synthetic_for_tests(343),
                "zombie child".to_owned(),
                None,
            )
            .expect("zombie child");
        kernel
            .exit_task(
                zombie_child.task.key().id,
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .expect("zombie child exit");

        let prepared = kernel
            .prepare_task_exit(
                parent.task.key().id,
                LinuxWaitStatus::from_wait_encoding(7 << 8),
                None,
            )
            .expect("prepare parent exit");
        assert_eq!(kernel.validate_invariants(), Ok(()));
        for reserved in [
            root.task.key().id,
            parent.task.key().id,
            live_child.task.key().id,
            zombie_child.task.key().id,
        ] {
            assert!(matches!(
                kernel.create_process_group(reserved, None),
                Err(KernelOperationError::TaskBusy(id)) if id == reserved
            ));
        }
        assert!(matches!(
            kernel.wait_child(
                parent.task.key().id,
                Some(zombie_child.task.key().id),
                WaitMode::Consume,
            ),
            Err(KernelOperationError::TaskBusy(id)) if id == parent.task.key().id
        ));

        drop(prepared);
        assert!(matches!(
            kernel.wait_child(
                parent.task.key().id,
                Some(zombie_child.task.key().id),
                WaitMode::Consume,
            ),
            Ok(WaitOutcome::Exited(_))
        ));
        assert!(!matches!(
            kernel.create_process_group(live_child.task.key().id, None),
            Err(KernelOperationError::TaskBusy(_))
        ));
    }

    #[test]
    fn prepared_task_exit_publishes_reparenting_and_subscriber_once() {
        let (kernel, root) = bootstrap(345);
        let plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let parent = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(346),
                "parent".to_owned(),
                None,
            )
            .expect("parent");
        let child = kernel
            .fork_task(
                &parent,
                plan,
                ThreadId::synthetic_for_tests(347),
                "child".to_owned(),
                None,
            )
            .expect("child");
        let subscriber = Arc::new(CountingExitSubscriber::default());
        assert_eq!(
            kernel.register_task_exit_subscriber(parent.task.key().id, &subscriber),
            Some(parent.task.key())
        );

        let prepared = kernel
            .prepare_task_exit(
                parent.task.key().id,
                LinuxWaitStatus::from_wait_encoding(9 << 8),
                None,
            )
            .expect("prepare parent exit");
        assert!(kernel.task_is_live(parent.task.key().id));
        assert_eq!(subscriber.0.load(Ordering::Acquire), 0);
        let zombie = prepared.commit().expect("commit parent exit");

        assert_eq!(zombie.status, LinuxWaitStatus::from_wait_encoding(9 << 8));
        assert_eq!(subscriber.0.load(Ordering::Acquire), 1);
        assert!(!kernel.task_is_live(parent.task.key().id));
        assert_eq!(
            kernel
                .task_identity(child.task.key().id)
                .expect("reparented child")
                .parent,
            Some(root.task.key())
        );
        assert!(matches!(
            kernel.wait_child(
                root.task.key().id,
                Some(parent.task.key().id),
                WaitMode::Observe,
            ),
            Ok(WaitOutcome::Exited(_))
        ));
        let after_exit = Arc::new(CountingExitSubscriber::default());
        assert_eq!(
            kernel.register_task_exit_subscriber(parent.task.key().id, &after_exit),
            Some(parent.task.key())
        );
        assert_eq!(after_exit.0.load(Ordering::Acquire), 1);
        assert_eq!(subscriber.0.load(Ordering::Acquire), 1);
    }

    #[test]
    fn exiting_parent_reparents_live_and_zombie_children_to_root() {
        let (kernel, root) = bootstrap(395);
        let parent = kernel
            .fork_task(
                &root,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
                ThreadId::synthetic_for_tests(396),
                "parent".to_string(),
                None,
            )
            .expect("parent");
        let grandchild = kernel
            .fork_task(
                &parent,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
                ThreadId::synthetic_for_tests(397),
                "grandchild".to_string(),
                None,
            )
            .expect("grandchild");
        let grandchild_id = grandchild.task.key().id;
        let refreshed_parent = kernel
            .context(parent.task.key().id, parent.thread.key().tid)
            .expect("refreshed parent");
        let live_grandchild = kernel
            .fork_task(
                &refreshed_parent,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
                ThreadId::synthetic_for_tests(398),
                "live grandchild".to_string(),
                None,
            )
            .expect("live grandchild");
        let parent_id = parent.task.key().id;
        drop(grandchild);

        kernel
            .exit_task(grandchild_id, LinuxWaitStatus::from_wait_encoding(0), None)
            .expect("grandchild exit");
        kernel
            .exit_task(parent_id, LinuxWaitStatus::from_wait_encoding(0), None)
            .expect("parent exit");

        let zombie = kernel
            .registry()
            .exited_process(grandchild_id)
            .expect("reparented zombie");
        assert_eq!(zombie.parent, Some(root.task.key()));
        assert_eq!(live_grandchild.task.parent(), Some(root.task.key()));
        let descendant = kernel
            .fork_task(
                &live_grandchild,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
                ThreadId::synthetic_for_tests(399),
                "reparented descendant".to_string(),
                None,
            )
            .expect("ordinary fork does not inherit the caller's parent association");
        assert_eq!(descendant.task.parent(), Some(live_grandchild.task.key()));
        assert!(matches!(
            kernel.fork_task(
                &live_grandchild,
                ClonePlan::from_flags(LinuxCloneFlags::PARENT).expect("CLONE_PARENT plan"),
                ThreadId::synthetic_for_tests(400),
                "stale CLONE_PARENT descendant".to_string(),
                None,
            ),
            Err(KernelOperationError::StaleContext)
        ));
        assert!(matches!(
            kernel.wait_child(root.task.key().id, Some(grandchild_id), WaitMode::Consume),
            Ok(WaitOutcome::Exited(_))
        ));
        kernel.sweep_retired_threads();
        assert!(!kernel.ids().is_reserved_number(grandchild_id.raw()));
    }

    /// Under Linux sigaction(2), waitid(2), and signal(7), child exit produces
    /// a SIGCHLD signal with siginfo_t containing si_code = CLD_EXITED, si_pid,
    /// si_uid, and si_status. When SIGCHLD is blocked, it queues in the parent's
    /// pending set retaining the siginfo payload.
    #[test]
    fn child_exit_posts_sigchld_with_siginfo_to_parent_when_blocked() {
        let (kernel, root) = bootstrap(19_600);
        root.signal_authority()
            .set_blocked(carrick_abi::SigSet::EMPTY.with(carrick_abi::LINUX_SIGCHLD));

        let plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let child = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(19_601),
                "child".to_string(),
                None,
            )
            .expect("fork child");
        let child_key = child.task().key();
        let child_pid = child_key.id.raw();

        let zombie = kernel
            .exit_task_key_eventually(child_key, LinuxWaitStatus::from_wait_encoding(42 << 8))
            .expect("exit child");
        assert_eq!(zombie.parent, Some(root.task().key()));

        let pending = root
            .task()
            .shared()
            .pending_signals()
            .take_lowest_in(carrick_abi::SigSet::EMPTY.with(carrick_abi::LINUX_SIGCHLD))
            .expect("parent receives pending SIGCHLD");
        assert_eq!(pending.signal.raw(), carrick_abi::LINUX_SIGCHLD);
        let info = pending.siginfo.expect("child exit siginfo");
        let si_signo = info.si_signo;
        let si_code = info.si_code;
        let si_addr = info.si_addr;
        let si_status = i32::from_le_bytes(info._pad[0..4].try_into().unwrap());
        assert_eq!(si_signo, carrick_abi::LINUX_SIGCHLD);
        assert_eq!(si_code, libc::CLD_EXITED);
        assert_eq!((si_addr & 0xffff_ffff) as i32, child_pid);
        assert_eq!((si_addr >> 32) as u32, 0);
        assert_eq!(si_status, 42);
    }

    /// Under Linux sigaction(2), waitid(2), and signal(7), child death by signal
    /// produces SIGCHLD with si_code = CLD_KILLED and si_status set to the
    /// terminating signal number.
    #[test]
    fn child_signaled_exit_posts_cld_killed_to_parent() {
        let (kernel, root) = bootstrap(19_610);
        root.signal_authority()
            .set_blocked(carrick_abi::SigSet::EMPTY.with(carrick_abi::LINUX_SIGCHLD));

        let plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let child = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(19_611),
                "child".to_string(),
                None,
            )
            .expect("fork child");
        let child_key = child.task().key();
        let child_pid = child_key.id.raw();

        let zombie = kernel
            .exit_task_key_eventually(child_key, LinuxWaitStatus::from_wait_encoding(9))
            .expect("exit child");
        assert_eq!(zombie.parent, Some(root.task().key()));

        let pending = root
            .task()
            .shared()
            .pending_signals()
            .take_lowest_in(carrick_abi::SigSet::EMPTY.with(carrick_abi::LINUX_SIGCHLD))
            .expect("parent receives pending SIGCHLD");
        let info = pending.siginfo.expect("child exit siginfo");
        let si_signo = info.si_signo;
        let si_code = info.si_code;
        let si_addr = info.si_addr;
        let si_status = i32::from_le_bytes(info._pad[0..4].try_into().unwrap());
        assert_eq!(si_signo, carrick_abi::LINUX_SIGCHLD);
        assert_eq!(si_code, libc::CLD_KILLED);
        assert_eq!((si_addr & 0xffff_ffff) as i32, child_pid);
        assert_eq!((si_addr >> 32) as u32, 0);
        assert_eq!(si_status, 9);
    }

    #[test]
    fn child_exit_with_default_ignore_unblocked_does_not_post_to_parent() {
        let (kernel, root) = bootstrap(19_615);
        let plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let child = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(19_616),
                "child-unblocked".to_string(),
                None,
            )
            .expect("fork child");
        let child_key = child.task().key();

        kernel
            .exit_task_key_eventually(child_key, LinuxWaitStatus::from_wait_encoding(0))
            .expect("exit child");

        assert_eq!(
            root.task().shared().pending_signals().present(),
            carrick_abi::SigSet::EMPTY
        );
    }

    #[test]
    fn child_exit_with_none_signal_does_not_post_to_parent() {
        let (kernel, root) = bootstrap(19_620);
        root.signal_authority()
            .set_blocked(carrick_abi::SigSet::EMPTY.with(carrick_abi::LINUX_SIGCHLD));
        let plan = ClonePlan::from_flags(LinuxCloneFlags::empty())
            .expect("fork plan")
            .with_exit_signal(crate::kernel::ids::ChildExitSignal::None);
        let child = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(19_621),
                "child-no-signal".to_string(),
                None,
            )
            .expect("fork child");
        let child_key = child.task().key();

        kernel
            .exit_task_key_eventually(child_key, LinuxWaitStatus::from_wait_encoding(0))
            .expect("exit child");

        assert_eq!(
            root.task().shared().pending_signals().present(),
            carrick_abi::SigSet::EMPTY
        );
    }

    #[test]
    fn child_exit_with_ignored_signal_does_not_post_to_parent() {
        let (kernel, root) = bootstrap(19_630);
        let mut ign_action = carrick_abi::LinuxSigaction::empty();
        ign_action.sa_handler = carrick_abi::LINUX_SIG_IGN;
        root.task()
            .shared()
            .sighand()
            .install_action(crate::kernel::ids::LinuxSignal::SIGCHLD, ign_action);

        let plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let child = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(19_631),
                "child-ignored".to_string(),
                None,
            )
            .expect("fork child");
        let child_key = child.task().key();

        kernel
            .exit_task_key_eventually(child_key, LinuxWaitStatus::from_wait_encoding(0))
            .expect("exit child");

        assert_eq!(
            root.task().shared().pending_signals().present(),
            carrick_abi::SigSet::EMPTY,
            "explicitly ignored SIGCHLD must not leave pending state behind"
        );
    }

    #[test]
    fn child_exit_wakes_enrolled_parent_even_when_signal_is_none_or_ignored() {
        let (kernel, root) = bootstrap(19_640);
        let mut ign_action = carrick_abi::LinuxSigaction::empty();
        ign_action.sa_handler = carrick_abi::LINUX_SIG_IGN;
        root.task()
            .shared()
            .sighand()
            .install_action(crate::kernel::ids::LinuxSignal::SIGCHLD, ign_action);

        let wake_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wake_count_cb = Arc::clone(&wake_count);
        let current_gen = root.task().wake_generation();
        let _subscription = root.task().subscribe_wake(
            current_gen,
            Arc::new(move |_gen| {
                wake_count_cb.fetch_add(1, Ordering::SeqCst);
            }),
        );

        // Child 1: exit_signal = None
        let plan_none = ClonePlan::from_flags(LinuxCloneFlags::empty())
            .expect("fork plan")
            .with_exit_signal(crate::kernel::ids::ChildExitSignal::None);
        let child_none = kernel
            .fork_task(
                &root,
                plan_none,
                ThreadId::synthetic_for_tests(19_641),
                "child-none".to_string(),
                None,
            )
            .expect("fork child none");
        kernel
            .exit_task_key_eventually(
                child_none.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
            )
            .expect("exit child none");
        assert!(
            wake_count.load(Ordering::SeqCst) >= 1,
            "parent must be woken on ChildExitSignal::None exit"
        );

        // Re-subscribe for Child 2: exit_signal = SIGCHLD (ignored)
        let wake_count_before_2 = wake_count.load(Ordering::SeqCst);
        let current_gen_2 = root.task().wake_generation();
        let wake_count_cb2 = Arc::clone(&wake_count);
        let _subscription_2 = root.task().subscribe_wake(
            current_gen_2,
            Arc::new(move |_gen| {
                wake_count_cb2.fetch_add(1, Ordering::SeqCst);
            }),
        );

        let plan_ign = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let child_ign = kernel
            .fork_task(
                &root,
                plan_ign,
                ThreadId::synthetic_for_tests(19_642),
                "child-ign".to_string(),
                None,
            )
            .expect("fork child ign");
        kernel
            .exit_task_key_eventually(
                child_ign.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
            )
            .expect("exit child ign");
        assert!(
            wake_count.load(Ordering::SeqCst) > wake_count_before_2,
            "parent must be woken on SIG_IGN child exit"
        );
    }

    #[test]
    fn child_exit_wake_callback_does_not_hold_registry_lock() {
        let (kernel, root) = bootstrap(19_650);

        // Test 1: Suppressed exit path (SIG_DFL, unblocked SIGCHLD -> parent receives wake, no signal posted)
        let unposted_lock_available = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let unposted_lock_cb = Arc::clone(&unposted_lock_available);
        let kernel_cb = Arc::clone(&kernel);
        let current_gen = root.task().wake_generation();
        let _sub1 = root.task().subscribe_wake(
            current_gen,
            Arc::new(move |_gen| {
                // If the registry lock is not held, try_write will succeed (None if any read or write lock held).
                if kernel_cb.registry().settled().try_write().is_some() {
                    unposted_lock_cb.store(true, Ordering::SeqCst);
                }
            }),
        );

        let plan = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let child1 = kernel
            .fork_task(
                &root,
                plan,
                ThreadId::synthetic_for_tests(19_651),
                "child-unposted".to_string(),
                None,
            )
            .expect("fork child");
        unposted_lock_available.store(false, Ordering::SeqCst);
        kernel
            .exit_task_key_eventually(child1.task().key(), LinuxWaitStatus::from_wait_encoding(0))
            .expect("exit child 1");
        assert!(
            unposted_lock_available.load(Ordering::SeqCst),
            "registry state lock must not be held when waking parent on unposted child exit"
        );

        // Test 2: Posted exit path (SIGCHLD blocked -> parent receives posted SIGCHLD with siginfo, which wakes parent)
        root.signal_authority()
            .set_blocked(carrick_abi::SigSet::EMPTY.with(carrick_abi::LINUX_SIGCHLD));
        let posted_lock_available = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let posted_lock_cb = Arc::clone(&posted_lock_available);
        let kernel_cb2 = Arc::clone(&kernel);
        let current_gen2 = root.task().wake_generation();
        let _sub2 = root.task().subscribe_wake(
            current_gen2,
            Arc::new(move |_gen| {
                if kernel_cb2.registry().settled().try_write().is_some() {
                    posted_lock_cb.store(true, Ordering::SeqCst);
                }
            }),
        );

        let plan2 = ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan");
        let child2 = kernel
            .fork_task(
                &root,
                plan2,
                ThreadId::synthetic_for_tests(19_652),
                "child-posted".to_string(),
                None,
            )
            .expect("fork child 2");
        posted_lock_available.store(false, Ordering::SeqCst);
        kernel
            .exit_task_key_eventually(child2.task().key(), LinuxWaitStatus::from_wait_encoding(0))
            .expect("exit child 2");
        assert!(
            posted_lock_available.load(Ordering::SeqCst),
            "registry state lock must not be held when waking parent on posted child exit"
        );
    }
}
