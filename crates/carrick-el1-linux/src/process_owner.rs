//! Native process-resource adapter over the single shared process registry.
//!
//! The enclosing native graph guard supplies exclusive access to this owner.
//! Child admission retains that access through publication; exit custody retains
//! it through shared topology/receipt publication and exact reservation release.
//! Cancellation and scheduler wakes occur after the enclosing guard is dropped.
//! Native leaf signal locks may be sampled under the guard so selection and
//! notification retain the same exact parent generation.
//! This adapter returns custody, never syscall completion or a CPU/MM operation.
extern crate alloc;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use carrick_personality_linux::identity::TaskCredentials;
use carrick_personality_linux::lifecycle::LinuxWaitStatus;
use carrick_sched_core::process::birth::{
    AdmittedProcessBirth, BirthAttachment, BirthError, BirthLive, BirthSnapshot,
};
use carrick_sched_core::process::exit::{
    AutoreapParent, DeferredAutoreap, ExitEffectSource, ExitError, ExitLive, ExitLivePublication,
    ExitMember, ExitNotificationSource, ExitParentPermit, ExitParentTarget, ExitRetiring,
    ExitSignalSource, ExitZombie, ExitZombiePublication, PreparedExitEffects,
    PreparedExitParticipant, PreparedExitTopology, ReadyExitEffects, ReleasedTaskSet,
    ReservedTaskSet, TaskGraphReservation, TaskRevision, TaskSetError,
};
use carrick_sched_core::process::registry::{
    ProcessGroupRecord, ProcessRegistry, RegistryFailure, RegistryInvariant, SessionRecord,
};
use carrick_sched_core::process::wait::ExitWaitPhase;
use carrick_sched_core::process::wait::{
    ConsumedWait, TaskWakeGeneration, WaitError, WaitIdentity, WaitIdentitySource, WaitJobControl,
    WaitLive, WaitQuery, WaitReadiness, WaitSelection, WaitZombie,
};
use carrick_sched_core::process::{
    ChildExitSignal, ProcessContext, ProcessGroupId, ProcessRelations, RlimitSet, SessionId,
    TaskId, TaskIdentity, TaskKey, TaskLifecycle, TaskRusage, Zombie,
};
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};

/// The exiting lane owns publication; the receipt retains an observer,
/// including across reparenting. Dropping never completes a retirement.
#[must_use = "publish only after member cancellation and MM retirement"]
pub struct ExitRetirementPublication {
    task: TaskKey,
    readiness: Arc<AtomicBool>,
}

/// Primitive resource accesses for this row only. These hooks never choose a
/// process identity, adopter, zombie, exit target, mapping or process population.
pub trait NativeProcessCustody {
    type Context: ProcessContext;
    type Claim;
    type Event;
    type Credit;
    type Error;
    type Transaction: Copy + Eq;
    type Member: ExitMember;
    type Resources;
    type SignalTarget: ExitSignalSource;
    fn next_revision(&self, current: TaskRevision) -> Result<TaskRevision, Self::Error>;
    fn reserve_exit_credit(&self, current: TaskRevision) -> Result<Self::Credit, Self::Error>;
    fn consume_exit_credit(&self, credit: &mut Self::Credit, current: TaskRevision)
    -> TaskRevision;
    fn wait_event(&self, flags: WaitJobControl, consume: bool) -> Option<Self::Event>;
    fn wake_generation(&self) -> TaskWakeGeneration;
    fn own_members_and_resources(&self) -> (Vec<Self::Member>, Self::Resources);
    /// Retain a handle only; shared `prepare()` samples signal locks after
    /// cancellation. Native leaf locks permit preparation under graph custody;
    /// scheduler work must remain outside the enclosing registry guard.
    fn signal_target(&self) -> Self::SignalTarget;
    fn autoreaps_children(&self) -> bool;
    fn own_rusage(&self) -> TaskRusage;
}

/// Immutable task identity and historical receipt metadata. Parent/children are
/// stored only in the shared ProcessRelations belonging to the same live row.
pub struct GuestTaskMetadata<C, U> {
    pub key: TaskKey,
    pub container: C,
    pub namespace_pid: u32,
    pub identity: TaskIdentity,
    pub namespace_process_group: u32,
    pub namespace_session: u32,
    /// Encode a UID into the immutable zombie receipt's presentation domain.
    pub receipt_uid: fn(carrick_personality_linux::identity::TaskUid) -> U,
    pub exit_signal: ChildExitSignal,
    pub diagnostic_name: String,
}

pub struct GuestTask<C, U, N: NativeProcessCustody> {
    state: Box<GuestTaskState<C, U, N>>,
}

/// Registry operations move one owner, never an ISA context or resource row.
pub struct GuestTaskState<C, U, N: NativeProcessCustody> {
    metadata: GuestTaskMetadata<C, U>,
    exit_tid: u32,
    relations: ProcessRelations,
    revision: TaskRevision,
    exiting: AtomicBool,
    custody: Box<GuestRetiringState<N>>,
    claim: N::Claim,
    tracer: Option<TaskKey>,
    tracees: BTreeSet<TaskKey>,
    children_rusage: TaskRusage,
    pub rlimits: RlimitSet,
    pub umask: u32,
    /// The process's cwd and root (#1392). Its threads share this row, which
    /// is `CLONE_FS`; fork copies it. `None` when a host-served root's fork
    /// seed was refused: the cwd is unknown and path calls stay unrouted.
    pub fs: Option<carrick_personality_linux::task_fs::TaskFs>,
    pub personality: u64,
    pub pdeathsig: u8,
    pub dumpable: u32,
    pub no_new_privs: bool,
    pub child_subreaper: bool,
    pub has_execed: bool,
    pub threads: GuestThreads,
}

impl<C, U, N: NativeProcessCustody> core::ops::Deref for GuestTaskState<C, U, N> {
    type Target = GuestRetiringState<N>;
    fn deref(&self) -> &Self::Target {
        &self.custody
    }
}
impl<C, U, N: NativeProcessCustody> core::ops::DerefMut for GuestTaskState<C, U, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.custody
    }
}

impl<C, U, N: NativeProcessCustody> core::ops::Deref for GuestTask<C, U, N> {
    type Target = GuestTaskState<C, U, N>;
    fn deref(&self) -> &Self::Target {
        &self.state
    }
}
impl<C, U, N: NativeProcessCustody> core::ops::DerefMut for GuestTask<C, U, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.state
    }
}

#[derive(Clone)]
pub struct GuestThreadState {
    pub tid: u32,
    pub credentials: TaskCredentials,
    pub comm: [u8; 16],
}

#[derive(Clone)]
pub struct GuestThreads {
    pub threads: Vec<GuestThreadState>,
}

impl GuestThreads {
    #[inline(never)]
    pub fn new(leader_tid: u32) -> Self {
        Self {
            threads: alloc::vec![GuestThreadState {
                tid: leader_tid,
                credentials: TaskCredentials::ROOT,
                comm: [0u8; 16],
            }],
        }
    }

    #[inline(never)]
    pub fn has_thread(&self, tid: u32) -> bool {
        self.threads.iter().any(|t| t.tid == tid)
    }

    #[inline(never)]
    pub fn credentials_for(&self, tid: u32) -> Result<&TaskCredentials, i64> {
        self.threads
            .iter()
            .find(|t| t.tid == tid)
            .map(|t| &t.credentials)
            .ok_or(carrick_personality_linux::identity::ESRCH)
    }

    #[inline(never)]
    pub fn credentials_for_mut(&mut self, tid: u32) -> Result<&mut TaskCredentials, i64> {
        self.threads
            .iter_mut()
            .find(|t| t.tid == tid)
            .map(|t| &mut t.credentials)
            .ok_or(carrick_personality_linux::identity::ESRCH)
    }

    #[inline(never)]
    pub fn comm_for(&self, tid: u32) -> Result<&[u8; 16], i64> {
        self.threads
            .iter()
            .find(|t| t.tid == tid)
            .map(|t| &t.comm)
            .ok_or(carrick_personality_linux::identity::ESRCH)
    }

    #[inline(never)]
    pub fn comm_for_mut(&mut self, tid: u32) -> Result<&mut [u8; 16], i64> {
        self.threads
            .iter_mut()
            .find(|t| t.tid == tid)
            .map(|t| &mut t.comm)
            .ok_or(carrick_personality_linux::identity::ESRCH)
    }

    /// Reserve rows for a group of `total` threads, so the births a thread
    /// stock has admitted never allocate when they publish their row.
    pub fn try_reserve_total(
        &mut self,
        total: usize,
    ) -> Result<(), alloc::collections::TryReserveError> {
        self.threads
            .try_reserve(total.saturating_sub(self.threads.len()))
    }

    #[inline(never)]
    pub fn spawn_thread(&mut self, caller_tid: u32, child_tid: u32) -> Result<(), i64> {
        let (creds, comm) = {
            let caller = self
                .threads
                .iter()
                .find(|t| t.tid == caller_tid)
                .ok_or(carrick_personality_linux::identity::ESRCH)?;
            // Fallible: a metadata capacity miss here is ENOMEM for this
            // clone, never an allocation panic in the ring (#2734).
            let credentials = caller
                .credentials
                .try_clone()
                .map_err(|_| carrick_personality_linux::identity::ENOMEM)?;
            (credentials, caller.comm)
        };
        if let Some(entry) = self.threads.iter_mut().find(|t| t.tid == child_tid) {
            entry.credentials = creds;
            entry.comm = comm;
        } else {
            self.threads
                .try_reserve(1)
                .map_err(|_| carrick_personality_linux::identity::ENOMEM)?;
            self.threads.push(GuestThreadState {
                tid: child_tid,
                credentials: creds,
                comm,
            });
        }
        Ok(())
    }

    #[inline(never)]
    pub fn remove_thread(&mut self, tid: u32) {
        self.threads.retain(|t| t.tid != tid);
    }

    #[inline(never)]
    pub fn reset_single(&mut self, tid: u32, creds: TaskCredentials, comm: [u8; 16]) {
        self.threads.clear();
        self.threads.push(GuestThreadState {
            tid,
            credentials: creds,
            comm,
        });
    }
}

impl<C, U, N: NativeProcessCustody> GuestTaskState<C, U, N> {
    fn new(
        metadata: GuestTaskMetadata<C, U>,
        parent: Option<TaskKey>,
        context: Box<N::Context>,
        native: N,
        claim: N::Claim,
    ) -> Self {
        let leader_tid = metadata.namespace_pid;
        Self {
            metadata,
            exit_tid: leader_tid,
            relations: ProcessRelations::new(parent),
            revision: TaskRevision::INITIAL,
            exiting: AtomicBool::new(false),
            custody: Box::new(GuestRetiringState { context, native }),
            claim,
            tracer: None,
            tracees: BTreeSet::new(),
            children_rusage: TaskRusage::default(),
            rlimits: RlimitSet::DEFAULT,
            umask: 0o022,
            fs: Some(carrick_personality_linux::task_fs::TaskFs::default()),
            personality: 0,
            pdeathsig: 0,
            dumpable: 1,
            no_new_privs: false,
            child_subreaper: false,
            has_execed: false,
            threads: GuestThreads::new(leader_tid),
        }
    }
}

impl<C, U, N: NativeProcessCustody> GuestTask<C, U, N> {
    pub fn new(
        metadata: GuestTaskMetadata<C, U>,
        parent: Option<TaskKey>,
        context: Box<N::Context>,
        native: N,
        claim: N::Claim,
    ) -> Self {
        Self {
            state: Box::new(GuestTaskState::new(
                metadata, parent, context, native, claim,
            )),
        }
    }
    #[inline]
    pub fn init_leader(&mut self, tid: u32, creds: TaskCredentials, comm: [u8; 16]) {
        self.threads.reset_single(tid, creds, comm);
    }
    #[inline]
    pub fn has_thread(&self, tid: u32) -> bool {
        self.threads.has_thread(tid)
    }
    #[inline]
    pub fn credentials_for(&self, tid: u32) -> Result<&TaskCredentials, i64> {
        self.threads.credentials_for(tid)
    }
    #[inline]
    pub fn credentials_for_mut(&mut self, tid: u32) -> Result<&mut TaskCredentials, i64> {
        self.threads.credentials_for_mut(tid)
    }
    #[inline]
    pub fn comm_for(&self, tid: u32) -> Result<&[u8; 16], i64> {
        self.threads.comm_for(tid)
    }
    #[inline]
    pub fn comm_for_mut(&mut self, tid: u32) -> Result<&mut [u8; 16], i64> {
        self.threads.comm_for_mut(tid)
    }
    #[inline]
    pub fn spawn_thread(&mut self, caller_tid: u32, child_tid: u32) -> Result<(), i64> {
        self.threads.spawn_thread(caller_tid, child_tid)
    }
    #[inline]
    pub fn remove_thread(&mut self, tid: u32) {
        if tid != self.metadata.namespace_pid {
            self.threads.remove_thread(tid);
        }
    }
    #[inline]
    pub fn select_exit_thread(&mut self, tid: u32) -> Result<(), i64> {
        self.credentials_for(tid)?;
        self.exit_tid = tid;
        Ok(())
    }
    #[inline]
    pub fn leader_credentials(&self) -> Result<&TaskCredentials, i64> {
        self.credentials_for(self.metadata.namespace_pid)
    }
    pub fn key(&self) -> TaskKey {
        self.metadata.key
    }
    pub fn metadata(&self) -> &GuestTaskMetadata<C, U> {
        &self.metadata
    }
    pub fn metadata_mut(&mut self) -> &mut GuestTaskMetadata<C, U> {
        &mut self.metadata
    }
    pub fn parent(&self) -> Option<TaskKey> {
        self.relations.parent()
    }
    pub fn children(&self) -> &BTreeSet<TaskKey> {
        self.relations.children()
    }
    pub fn revision(&self) -> TaskRevision {
        self.revision
    }
    pub fn identity(&self) -> TaskIdentity {
        self.metadata.identity
    }
    pub fn lifecycle(&self) -> TaskLifecycle {
        if self.exiting.load(Ordering::Acquire) {
            TaskLifecycle::Exiting
        } else {
            TaskLifecycle::Live
        }
    }
    pub fn context(&self) -> &N::Context {
        &self.context
    }
    pub fn context_mut(&mut self) -> &mut N::Context {
        &mut self.context
    }
    pub fn native(&self) -> &N {
        &self.native
    }
    pub fn native_mut(&mut self) -> &mut N {
        &mut self.native
    }
    pub fn children_rusage(&self) -> TaskRusage {
        self.children_rusage
    }
}
impl<C, U, N: NativeProcessCustody> WaitIdentitySource for GuestTask<C, U, N> {
    fn wait_identity(&self) -> WaitIdentity {
        WaitIdentity {
            key: self.metadata.key,
            parent: self.relations.parent(),
            tracer: self.tracer,
            group: self.metadata.identity.process_group,
            exit_signal: self.metadata.exit_signal,
        }
    }
}
impl<C, U, N: NativeProcessCustody> BirthLive for GuestTask<C, U, N> {
    type Error = N::Error;
    fn birth_lifecycle(&self) -> TaskLifecycle {
        self.lifecycle()
    }
    fn birth_revision(&self) -> TaskRevision {
        self.revision
    }
    fn birth_session(&self) -> SessionId {
        self.metadata.identity.session
    }
    fn birth_prepare_parent_revision(&self) -> Result<TaskRevision, N::Error> {
        self.native.next_revision(self.revision)
    }
    fn birth_publish_child(&mut self, child: TaskKey, revision: TaskRevision) {
        self.relations.add_child(child);
        self.revision = revision;
    }
}
impl<C, U, N: NativeProcessCustody> WaitLive for GuestTask<C, U, N> {
    type Event = N::Event;
    type Revision = TaskRevision;
    type Error = N::Error;
    fn wait_children(&self) -> Vec<TaskKey> {
        self.relations.children().iter().copied().collect()
    }
    fn wait_tracees(&self) -> Vec<TaskKey> {
        self.tracees.iter().copied().collect()
    }
    fn wait_wake_generation(&self) -> TaskWakeGeneration {
        self.native.wake_generation()
    }
    fn wait_event(&self, flags: WaitJobControl, consume: bool) -> Option<N::Event> {
        self.native.wait_event(flags, consume)
    }
    fn prepare_reap(&self) -> Result<TaskRevision, N::Error> {
        self.native.next_revision(self.revision)
    }
    fn commit_reap(&mut self, child: TaskKey, charge: TaskRusage, revision: TaskRevision) {
        self.relations.remove_child(child);
        self.children_rusage.user_time += charge.user_time;
        self.children_rusage.system_time += charge.system_time;
        self.revision = revision;
    }
}
impl<C: Copy, U, N: NativeProcessCustody> ExitLive<C> for GuestTask<C, U, N> {
    type Credit = N::Credit;
    type Error = N::Error;
    fn exit_container(&self) -> C {
        self.metadata.container
    }
    fn exit_lifecycle(&self) -> TaskLifecycle {
        self.lifecycle()
    }
    fn exit_children(&self) -> BTreeSet<TaskKey> {
        self.relations.children().clone()
    }
    fn exit_autoreaps(&self) -> bool {
        self.native.autoreaps_children()
    }
    fn exit_revision(&self) -> TaskRevision {
        self.revision
    }
    fn exit_reserve_credit(&self) -> Result<N::Credit, N::Error> {
        self.native.reserve_exit_credit(self.revision)
    }
}
impl<C: Copy, U, N: NativeProcessCustody> ExitLivePublication<C> for GuestTask<C, U, N> {
    fn exit_reparent(&mut self, parent: Option<TaskKey>) {
        self.relations.reparent(parent);
    }
    fn exit_publish_children(&mut self, children: BTreeSet<TaskKey>) {
        self.relations.publish_prepared_children(children);
    }
    fn exit_forget_child(&mut self, child: TaskKey) {
        self.relations.remove_child(child);
    }
    fn exit_publish_credit(&mut self, participant: PreparedExitParticipant<N::Credit>) {
        self.revision = participant.publish(self.revision, |credit, current| {
            self.native.consume_exit_credit(credit, current)
        });
    }
}
impl<C: Copy, U, N: NativeProcessCustody> ExitEffectSource<C> for GuestTask<C, U, N> {
    type Member = N::Member;
    type Resources = N::Resources;
    fn exit_members(&self) -> (Vec<N::Member>, N::Resources) {
        self.native.own_members_and_resources()
    }
    fn exit_begin(&self) -> bool {
        self.exiting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}
impl<C, U, N: NativeProcessCustody> ExitNotificationSource for GuestTask<C, U, N> {
    type Target = N::SignalTarget;
    fn exit_notification_target(&self) -> N::SignalTarget {
        self.native.signal_target()
    }
}

/// Owned numeric/resource custody is never cloned with the semantic receipt.
pub struct GuestZombie<C, U, Claim, Credit> {
    pub receipt: Zombie<C, U, LinuxWaitStatus>,
    pub claim: Claim,
    retirement: Arc<AtomicBool>,
    autoreap: Option<DeferredAutoreap<Credit>>,
}
impl<C, U, Claim, Credit> WaitZombie<C, U> for GuestZombie<C, U, Claim, Credit> {
    type Status = LinuxWaitStatus;
    fn exit_wait_phase(&self) -> ExitWaitPhase {
        if self.retirement.load(Ordering::Acquire) {
            ExitWaitPhase::Waitable
        } else {
            ExitWaitPhase::Retiring
        }
    }
    fn wait_zombie(&self) -> &Zombie<C, U, LinuxWaitStatus> {
        &self.receipt
    }
}
impl<C, U, Claim, Credit> ExitZombie for GuestZombie<C, U, Claim, Credit> {
    fn exit_parent(&self) -> Option<TaskKey> {
        self.receipt.parent
    }
    fn exit_key(&self) -> TaskKey {
        self.receipt.key
    }
    fn exit_is_autoreap(&self) -> bool {
        self.autoreap.is_some()
    }
}
impl<C, U, Claim, Credit> ExitZombiePublication<Credit> for GuestZombie<C, U, Claim, Credit> {
    fn exit_reparent(&mut self, parent: Option<TaskKey>) {
        self.receipt.parent = parent;
    }
    fn exit_publish_autoreap(&mut self, accounting: DeferredAutoreap<Credit>) {
        self.autoreap = Some(accounting);
    }
    fn exit_reparent_autoreap(&mut self, parent: AutoreapParent<Credit>) {
        if let Some(accounting) = &mut self.autoreap {
            accounting.reparent(parent);
        }
    }
    fn exit_take_autoreap(&mut self) -> Option<DeferredAutoreap<Credit>> {
        self.autoreap.take()
    }
}

/// Native execution/MM/file custody leaves the registry at terminal publication;
/// only the numeric claim survives in the shared zombie record.
pub struct GuestRetiring<N: NativeProcessCustody> {
    identity: WaitIdentity,
    state: Box<GuestRetiringState<N>>,
}
/// Terminal custody remains owned while the registry publishes its receipt.
pub struct GuestRetiringState<N: NativeProcessCustody> {
    pub context: Box<N::Context>,
    pub native: N,
}
impl<N: NativeProcessCustody> core::ops::Deref for GuestRetiring<N> {
    type Target = GuestRetiringState<N>;
    fn deref(&self) -> &Self::Target {
        &self.state
    }
}
impl<N: NativeProcessCustody> GuestRetiring<N> {
    /// Custody the exit owner still has to hand back before it drops this.
    pub fn native_mut(&mut self) -> &mut N {
        &mut self.state.native
    }
}
impl<N: NativeProcessCustody> WaitIdentitySource for GuestRetiring<N> {
    fn wait_identity(&self) -> WaitIdentity {
        self.identity
    }
}
impl<N: NativeProcessCustody> ExitRetiring for GuestRetiring<N> {
    fn exit_key(&self) -> TaskKey {
        self.identity.key
    }
}

#[derive(::core::fmt::Debug)]
pub enum GuestProcessError<E> {
    InitialAlreadySeeded,
    InitialHasParent,
    Unknown(TaskId),
    Stale(TaskKey),
    AlreadyExiting(TaskId),
    Birth(BirthError<E>),
    Wait(WaitError<E>),
    Exit(ExitError<E>),
    Reservation(TaskSetError),
}
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum GuestProcessInvariant {
    Registry(RegistryInvariant),
    NamespaceInternalIdentityOutOfRange(TaskKey),
    NamespaceVisibleIdentityLost(TaskKey),
    ExitCustodyLost(TaskKey),
    ExitPublicationLost(TaskKey),
    ExitReleaseLost(TaskKey),
}
pub trait GuestProcessFailure: RegistryFailure {
    fn fail_process(invariant: GuestProcessInvariant) -> !;
}
#[derive(::core::fmt::Debug)]
pub struct GuestRegistryFailure;
impl RegistryFailure for GuestRegistryFailure {
    fn fail(invariant: RegistryInvariant) -> ! {
        Self::fail_process(GuestProcessInvariant::Registry(invariant))
    }
}
impl GuestProcessFailure for GuestRegistryFailure {
    fn fail_process(invariant: GuestProcessInvariant) -> ! {
        super::dispatch::invalid_completion(super::dispatch::NativeInvariant::ProcessGraph(
            invariant,
        ))
    }
}

pub type GuestExitReceipt<C, U, N> =
    GuestZombie<C, U, <N as NativeProcessCustody>::Claim, <N as NativeProcessCustody>::Credit>;
pub type GuestExitReceipts<C, U, N> = BTreeMap<TaskId, GuestExitReceipt<C, U, N>>;

type GuestRegistry<C, U, N, F> = ProcessRegistry<
    C,
    GuestTask<C, U, N>,
    GuestZombie<C, U, <N as NativeProcessCustody>::Claim, <N as NativeProcessCustody>::Credit>,
    GuestRetiring<N>,
    TaskGraphReservation<<N as NativeProcessCustody>::Transaction>,
    (),
    (),
    (),
    F,
>;
type SharedGuestBirth<'a, C, U, N, F> = AdmittedProcessBirth<
    'a,
    C,
    GuestTask<C, U, N>,
    GuestZombie<C, U, <N as NativeProcessCustody>::Claim, <N as NativeProcessCustody>::Credit>,
    GuestRetiring<N>,
    <N as NativeProcessCustody>::Transaction,
    (),
    (),
    (),
    F,
>;
pub type GuestWaitSelection<C, U, N> =
    WaitSelection<Zombie<C, U, LinuxWaitStatus>, <N as NativeProcessCustody>::Event>;

pub type GuestConsumedWait<C, U, N> = ConsumedWait<
    Zombie<C, U, LinuxWaitStatus>,
    <N as NativeProcessCustody>::Event,
    GuestZombie<C, U, <N as NativeProcessCustody>::Claim, <N as NativeProcessCustody>::Credit>,
>;

pub struct GuestProcessOwner<C, U, N: NativeProcessCustody, F = GuestRegistryFailure> {
    registry: GuestRegistry<C, U, N, F>,
}
impl<C: Copy + Ord, U: Clone, N: NativeProcessCustody, F: GuestProcessFailure> Default
    for GuestProcessOwner<C, U, N, F>
{
    fn default() -> Self {
        Self::new()
    }
}
impl<C: Copy + Ord, U: Clone, N: NativeProcessCustody, F: GuestProcessFailure>
    GuestProcessOwner<C, U, N, F>
{
    pub fn new() -> Self {
        Self {
            registry: ProcessRegistry {
                epoch: 1,
                container_inits: BTreeMap::new(),
                tasks: BTreeMap::new(),
                zombies: BTreeMap::new(),
                retiring_tasks: BTreeMap::new(),
                process_groups: BTreeMap::new(),
                process_group_by_namespace: BTreeMap::new(),
                reservations: BTreeMap::new(),
                retired_threads: (),
                sessions: BTreeMap::new(),
                session_by_namespace: BTreeMap::new(),
                failure: PhantomData,
            },
        }
    }
    /// Bootstrap the one exact initial task and its group/session through the
    /// shared registry's identity indexes. No native identity is reconstructed.
    pub fn seed_initial(
        &mut self,
        task: GuestTask<C, U, N>,
    ) -> Result<(), GuestProcessError<N::Error>> {
        if !self.registry.container_inits.is_empty()
            || !self.registry.tasks.is_empty()
            || !self.registry.zombies.is_empty()
            || !self.registry.retiring_tasks.is_empty()
        {
            return Err(GuestProcessError::InitialAlreadySeeded);
        }
        if task.relations.parent().is_some() {
            return Err(GuestProcessError::InitialHasParent);
        }
        let key = task.metadata.key;
        let container = task.metadata.container;
        let identity = task.metadata.identity;
        self.registry.publish_process_group(
            identity.process_group,
            ProcessGroupRecord {
                object: (),
                members: BTreeSet::from([key]),
                container,
                namespace_id: task.metadata.namespace_process_group,
            },
        );
        self.registry.publish_session(
            identity.session,
            SessionRecord {
                object: (),
                process_groups: BTreeSet::from([identity.process_group]),
                container,
                namespace_id: task.metadata.namespace_session,
            },
        );
        self.registry.container_inits.insert(container, key);
        self.registry.tasks.insert(key.id, task);
        Ok(())
    }
    pub fn task(&self, key: TaskKey) -> Result<&GuestTask<C, U, N>, GuestProcessError<N::Error>> {
        let task = self
            .registry
            .tasks
            .get(&key.id)
            .ok_or(GuestProcessError::Unknown(key.id))?;
        if task.metadata.key != key {
            return Err(GuestProcessError::Stale(key));
        }
        if task.lifecycle() != TaskLifecycle::Live {
            return Err(GuestProcessError::AlreadyExiting(key.id));
        }
        Ok(task)
    }
    pub fn task_mut(
        &mut self,
        key: TaskKey,
    ) -> Result<&mut GuestTask<C, U, N>, GuestProcessError<N::Error>> {
        let task = self
            .registry
            .tasks
            .get_mut(&key.id)
            .ok_or(GuestProcessError::Unknown(key.id))?;
        if task.metadata.key != key {
            return Err(GuestProcessError::Stale(key));
        }
        if task.lifecycle() != TaskLifecycle::Live {
            return Err(GuestProcessError::AlreadyExiting(key.id));
        }
        Ok(task)
    }
    /// Resolve a visible process in the caller's container, including zombies.
    pub fn namespace_key(
        &self,
        caller: TaskKey,
        visible_pid: u32,
    ) -> Result<Option<TaskKey>, GuestProcessError<N::Error>> {
        self.namespace_key_in(
            caller,
            visible_pid,
            false,
            self.registry
                .tasks
                .values()
                .map(GuestTask::key)
                .chain(self.registry.zombies.values().map(|row| row.receipt.key)),
        )
    }
    pub fn find_task_by_thread(&self, container: C, tid: u32) -> Option<&GuestTask<C, U, N>> {
        self.registry.tasks.values().find(|row| {
            row.metadata.container == container
                && row.lifecycle() == TaskLifecycle::Live
                && row.has_thread(tid)
        })
    }
    /// setpgid(2)/setsid(2): move `task`'s membership in the shared
    /// registry together with its identity and revision, under this one
    /// owner borrow. Birth admission (`admit_process_birth`) and exit
    /// retirement (`remove_group_member`) read the group and session from the
    /// registry, so an identity changed only in the task's metadata leaves the
    /// process unable to fork (`BirthError::IdentityMissing`, #3543) and its
    /// exit retiring the wrong group. The left group, and then its session,
    /// retire when emptied. The revision advances, so a sibling thread's
    /// fork that captured the old identity is refused and reruns.
    pub fn change_process_group(
        &mut self,
        task: TaskKey,
        change: ProcessGroupChange,
    ) -> Result<(), ProcessGroupChangeRefusal> {
        let row = self
            .registry
            .tasks
            .get(&task.id)
            .filter(|row| row.metadata.key == task && row.lifecycle() == TaskLifecycle::Live)
            .ok_or(ProcessGroupChangeRefusal::Unknown)?;
        let container = row.metadata.container;
        let old_group = row.metadata.identity.process_group;
        let old_session = row.metadata.identity.session;
        let namespace_pid = row.metadata.namespace_pid;
        let revision = row
            .native
            .next_revision(row.revision)
            .map_err(|_| ProcessGroupChangeRefusal::Revision)?;
        let (group, session, namespace_group, namespace_session) = match change {
            ProcessGroupChange::Join { namespace_group } => {
                let group = *self
                    .registry
                    .process_group_by_namespace
                    .get(&(container, namespace_group))
                    .ok_or(ProcessGroupChangeRefusal::NoSuchGroup)?;
                if !self
                    .registry
                    .sessions
                    .get(&old_session)
                    .is_some_and(|record| record.process_groups.contains(&group))
                {
                    return Err(ProcessGroupChangeRefusal::NoSuchGroup);
                }
                (
                    group,
                    old_session,
                    namespace_group,
                    row.metadata.namespace_session,
                )
            }
            ProcessGroupChange::Lead => {
                let group = ProcessGroupId::from_leader(task.id);
                if group != old_group
                    && (self.registry.process_groups.contains_key(&group)
                        || self
                            .registry
                            .process_group_by_namespace
                            .contains_key(&(container, namespace_pid)))
                {
                    return Err(ProcessGroupChangeRefusal::InUse);
                }
                (
                    group,
                    old_session,
                    namespace_pid,
                    row.metadata.namespace_session,
                )
            }
            ProcessGroupChange::NewSession => {
                let group = ProcessGroupId::from_leader(task.id);
                let session = SessionId::from_leader(task.id);
                if self.registry.process_groups.contains_key(&group)
                    || self.registry.sessions.contains_key(&session)
                    || self
                        .registry
                        .process_group_by_namespace
                        .contains_key(&(container, namespace_pid))
                    || self
                        .registry
                        .session_by_namespace
                        .contains_key(&(container, namespace_pid))
                {
                    return Err(ProcessGroupChangeRefusal::InUse);
                }
                (group, session, namespace_pid, namespace_pid)
            }
        };
        if group == old_group && session == old_session {
            return Ok(());
        }
        // The row was validated above under this same borrow; update it
        // before any registry record changes, so no refusal is partial.
        let row = self
            .registry
            .tasks
            .get_mut(&task.id)
            .ok_or(ProcessGroupChangeRefusal::Unknown)?;
        row.metadata.identity.process_group = group;
        row.metadata.identity.session = session;
        row.metadata.namespace_process_group = namespace_group;
        row.metadata.namespace_session = namespace_session;
        row.revision = revision;
        // Publish the destination first: a session the task leaves can only
        // retire after its own group record has moved.
        if session != old_session {
            self.registry.publish_session(
                session,
                SessionRecord {
                    object: (),
                    process_groups: BTreeSet::new(),
                    container,
                    namespace_id: namespace_session,
                },
            );
        }
        match self.registry.process_groups.get_mut(&group) {
            Some(record) => {
                record.members.insert(task);
            }
            None => {
                self.registry.publish_process_group(
                    group,
                    ProcessGroupRecord {
                        object: (),
                        members: BTreeSet::from([task]),
                        container,
                        namespace_id: namespace_group,
                    },
                );
                if let Some(record) = self.registry.sessions.get_mut(&session) {
                    record.process_groups.insert(group);
                }
            }
        }
        self.registry
            .remove_group_member(old_group, old_session, task);
        Ok(())
    }
    pub fn group_exists_in_session(&self, session: u32, pgid: u32) -> bool {
        self.registry.tasks.values().any(|row| {
            row.lifecycle() == TaskLifecycle::Live
                && row.metadata.namespace_session == session
                && row.metadata.namespace_process_group == pgid
        })
    }
    pub fn tasks(&self) -> &BTreeMap<TaskId, GuestTask<C, U, N>> {
        &self.registry.tasks
    }
    pub fn tasks_mut(&mut self) -> &mut BTreeMap<TaskId, GuestTask<C, U, N>> {
        &mut self.registry.tasks
    }
    /// The exit lane presents its exact publication only after cancellation and
    /// MM retirement. Readiness and automatic removal share this graph guard.
    pub fn publish_exit_retirement(
        &mut self,
        publication: ExitRetirementPublication,
    ) -> Option<GuestExitReceipt<C, U, N>> {
        let receipt = self
            .registry
            .zombies
            .get(&publication.task.id)
            .filter(|receipt| {
                receipt.receipt.key == publication.task
                    && Arc::ptr_eq(&receipt.retirement, &publication.readiness)
            })
            .unwrap_or_else(|| {
                F::fail_process(GuestProcessInvariant::ExitPublicationLost(publication.task))
            });
        receipt.retirement.store(true, Ordering::Release);
        self.registry
            .complete_exit_autoreap(publication.task)
            .unwrap_or_else(|_| {
                F::fail_process(GuestProcessInvariant::ExitPublicationLost(publication.task))
            })
    }

    pub fn zombies(&self) -> &GuestExitReceipts<C, U, N> {
        &self.registry.zombies
    }
    pub fn namespace_child_key(
        &self,
        caller: TaskKey,
        visible_pid: u32,
    ) -> Result<Option<TaskKey>, GuestProcessError<N::Error>> {
        self.namespace_key_in(
            caller,
            visible_pid,
            true,
            self.task(caller)?.children().iter().copied(),
        )
    }
    fn namespace_key_in(
        &self,
        caller: TaskKey,
        visible_pid: u32,
        children_only: bool,
        mut candidates: impl Iterator<Item = TaskKey>,
    ) -> Result<Option<TaskKey>, GuestProcessError<N::Error>> {
        let container = self.task(caller)?.metadata.container;
        Ok(candidates.find(|key| {
            self.registry.tasks.get(&key.id).is_some_and(|row| {
                row.key() == *key
                    && (!children_only || row.parent() == Some(caller))
                    && row.metadata.container == container
                    && row.metadata.namespace_pid == visible_pid
            }) || self.registry.zombies.get(&key.id).is_some_and(|row| {
                row.receipt.key == *key
                    && (!children_only || row.receipt.parent == Some(caller))
                    && row.receipt.container == container
                    && row.receipt.namespace_pid == visible_pid
            })
        }))
    }
    pub fn namespace_child_group(
        &self,
        caller: TaskKey,
        visible_group: u32,
    ) -> Result<Option<carrick_sched_core::process::ProcessGroupId>, GuestProcessError<N::Error>>
    {
        let parent = self.task(caller)?;
        Ok(parent.children().iter().find_map(|key| {
            if let Some(row) = self.registry.tasks.get(&key.id).filter(|row| {
                row.key() == *key
                    && row.parent() == Some(caller)
                    && row.metadata.container == parent.metadata.container
                    && row.metadata.namespace_process_group == visible_group
            }) {
                return Some(row.identity().process_group);
            }
            self.registry
                .zombies
                .get(&key.id)
                .filter(|row| {
                    row.receipt.key == *key
                        && row.receipt.parent == Some(caller)
                        && row.receipt.container == parent.metadata.container
                        && row.receipt.namespace_process_group == visible_group
                })
                .map(|row| row.receipt.process_group)
        }))
    }
    pub fn capture_parent(
        &self,
        key: TaskKey,
    ) -> Result<BirthSnapshot, GuestProcessError<N::Error>> {
        let task = self.task(key)?;
        Ok(BirthSnapshot {
            key: task.metadata.key,
            revision: task.revision,
        })
    }
    /// Borrow the unpublished child rather than consume its resource custody on
    /// refusal. Native MM preparation remains caller-owned and rollback-capable
    /// until this shared guard-retained admission succeeds.
    pub fn admit_child(
        &mut self,
        caller: BirthSnapshot,
        parent: BirthSnapshot,
        child: &GuestTask<C, U, N>,
        attachment: BirthAttachment,
        permit: Option<&ReservedTaskSet<N::Transaction>>,
    ) -> Result<GuestChildAdmission<'_, C, U, N, F>, GuestProcessError<N::Error>> {
        let admission = self
            .registry
            .admit_process_birth(
                caller,
                parent,
                child.wait_identity(),
                child.metadata.identity.session,
                attachment,
                permit,
            )
            .map_err(GuestProcessError::Birth)?;
        Ok(GuestChildAdmission { admission })
    }
    /// Resource reservation only. Snapshot validation/publication remains in
    /// the shared birth admission; returned exact permits can be explicitly
    /// released/rolled back by native preparation's existing lifetime owner.
    pub fn reserve_birth(
        &mut self,
        caller: BirthSnapshot,
        parent: BirthSnapshot,
        transaction: N::Transaction,
    ) -> Result<ReservedTaskSet<N::Transaction>, GuestProcessError<N::Error>> {
        self.registry
            .reserve_task_set(alloc::vec![caller.key.id, parent.key.id], transaction)
            .map_err(GuestProcessError::Reservation)
    }
    pub fn release_birth(
        &mut self,
        permit: &ReservedTaskSet<N::Transaction>,
    ) -> Result<ReleasedTaskSet<N::Transaction>, GuestProcessError<N::Error>> {
        self.registry
            .release_task_set(permit)
            .map_err(GuestProcessError::Reservation)
    }
    pub fn rollback_birth(&mut self, permit: &ReservedTaskSet<N::Transaction>) -> bool {
        self.registry.rollback_task_set(permit)
    }
    pub fn precheck_wait(
        &self,
        caller: TaskKey,
        query: WaitQuery,
    ) -> Result<WaitReadiness, GuestProcessError<N::Error>> {
        self.task(caller)?;
        self.registry
            .admit_wait(caller.id)
            .map_err(GuestProcessError::Wait)?;
        self.registry
            .precheck_wait::<U>(caller.id, query)
            .map_err(GuestProcessError::Wait)
    }
    pub fn scan_wait(
        &self,
        caller: TaskKey,
        query: WaitQuery,
    ) -> Result<GuestWaitSelection<C, U, N>, GuestProcessError<N::Error>> {
        self.task(caller)?;
        self.registry
            .scan_wait(caller.id, query)
            .map_err(GuestProcessError::Wait)
    }
    pub fn consume_wait(
        &mut self,
        caller: TaskKey,
        query: WaitQuery,
    ) -> Result<GuestConsumedWait<C, U, N>, GuestProcessError<N::Error>> {
        self.task(caller)?;
        self.registry
            .consume_wait(caller.id, query)
            .map_err(GuestProcessError::Wait)
    }
    pub fn prepare_exit(
        &mut self,
        task: TaskKey,
        explicit_adopter: Option<TaskKey>,
    ) -> Result<GuestExitPreparation<'_, C, U, N, F>, GuestProcessError<N::Error>> {
        let topology = self
            .registry
            .prepare_exit_topology(task, explicit_adopter)
            .map_err(GuestProcessError::Exit)?;
        Ok(GuestExitPreparation {
            registry: &mut self.registry,
            task,
            topology,
        })
    }
    pub fn exit_notification_parent(&self, permit: &ExitParentPermit) -> Option<TaskKey> {
        self.registry.exit_notification_parent(permit)
    }

    /// Retain an exact shared parent target after exact member cancellation.
    /// Native leaf signal locks permit `target.prepare()` under graph custody,
    /// keeping recipient selection and notification atomic with reparenting.
    pub fn select_exit_parent(
        &self,
        permit: &ExitParentPermit,
    ) -> Option<ExitParentTarget<N::SignalTarget>> {
        self.registry.select_exit_parent(permit)
    }
}

/// The membership a [`GuestProcessOwner::change_process_group`] publishes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessGroupChange {
    /// setpgid(2) into the caller's session's existing group with this
    /// visible id.
    Join { namespace_group: u32 },
    /// setpgid(2) into a new group led by the task, in its session.
    Lead,
    /// setsid(2): a new session and group led by the task.
    NewSession,
}

/// Why a process-group change published nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessGroupChangeRefusal {
    /// The task is not live under this exact key (ESRCH).
    Unknown,
    /// No group with that id in the caller's session (EPERM).
    NoSuchGroup,
    /// The task's own id already names a group or session (EPERM).
    InUse,
    /// The task's revision cannot advance: its kernel accounting is
    /// exhausted (ENOMEM).
    Revision,
}

#[must_use = "publish admitted custody or release admission without graph publication"]
pub struct GuestChildAdmission<'a, C, U, N: NativeProcessCustody, F> {
    admission: SharedGuestBirth<'a, C, U, N, F>,
}
impl<C: Copy + Ord, U, N: NativeProcessCustody, F: RegistryFailure>
    GuestChildAdmission<'_, C, U, N, F>
{
    pub fn publish(self, child: GuestTask<C, U, N>) {
        self.admission.publish(child);
    }
}

/// Shared topology preparation holds registry custody; dropping before reserve
/// returns every owned participant credit without changing the graph.
#[must_use = "reserve the prepared exit or release its unchanged topology admission"]
pub struct GuestExitPreparation<
    'a,
    C: Copy + Ord,
    U: Clone,
    N: NativeProcessCustody,
    F: GuestProcessFailure,
> {
    registry: &'a mut GuestRegistry<C, U, N, F>,
    task: TaskKey,
    topology: PreparedExitTopology<N::Credit>,
}
impl<'a, C: Copy + Ord, U: Clone, N: NativeProcessCustody, F: GuestProcessFailure>
    GuestExitPreparation<'a, C, U, N, F>
{
    pub fn reserve(
        self,
        transaction: N::Transaction,
    ) -> Result<GuestReservedExit<'a, C, U, N, F>, GuestProcessError<N::Error>> {
        let permit = self
            .registry
            .reserve_exit_task_set(&self.topology, transaction)
            .map_err(GuestProcessError::Reservation)?;
        Ok(GuestReservedExit {
            registry: Some(self.registry),
            task: self.task,
            topology: Some(self.topology),
            permit: Some(permit),
        })
    }
}

/// A not-yet-begun exit automatically releases its exact reservation on drop.
/// The retained registry borrow makes rebinding/foreign rollback impossible.
#[must_use = "begin the admitted exit or drop it to roll back its reservation"]
pub struct GuestReservedExit<
    'a,
    C: Copy + Ord,
    U: Clone,
    N: NativeProcessCustody,
    F: GuestProcessFailure,
> {
    registry: Option<&'a mut GuestRegistry<C, U, N, F>>,
    task: TaskKey,
    topology: Option<PreparedExitTopology<N::Credit>>,
    permit: Option<ReservedTaskSet<N::Transaction>>,
}
impl<C: Copy + Ord, U: Clone, N: NativeProcessCustody, F: GuestProcessFailure> Drop
    for GuestReservedExit<'_, C, U, N, F>
{
    fn drop(&mut self) {
        if let (Some(registry), Some(permit)) = (self.registry.as_deref_mut(), self.permit.as_ref())
        {
            registry.rollback_task_set(permit);
        }
    }
}
impl<'a, C: Copy + Ord, U: Clone, N: NativeProcessCustody, F: GuestProcessFailure>
    GuestReservedExit<'a, C, U, N, F>
{
    /// Validate and retain exact member effects without publishing exit. The
    /// retained reservation rolls back on early return until publish commits.
    /// Keep topology and effects boxed across the nested publication frames.
    pub fn begin(self, status: LinuxWaitStatus) -> PendingExitResult<'a, C, U, N, F> {
        let registry = self
            .registry
            .as_deref()
            .unwrap_or_else(|| F::fail_process(GuestProcessInvariant::ExitCustodyLost(self.task)));
        let topology = self
            .topology
            .as_ref()
            .unwrap_or_else(|| F::fail_process(GuestProcessInvariant::ExitCustodyLost(self.task)));
        let permit = self
            .permit
            .as_ref()
            .unwrap_or_else(|| F::fail_process(GuestProcessInvariant::ExitCustodyLost(self.task)));
        let effects = registry
            .prepare_exit_effects(self.task, topology, permit)
            .map_err(GuestProcessError::Exit)?;
        Ok(Box::new(GuestPendingExit {
            reserved: self,
            status,
            effects,
        }))
    }
}

/// Exact uncommitted exit custody. Dropping this value releases its owned
/// reservation; task state, child topology and numeric claims remain live.
#[must_use = "publish the prepared exit or drop it to roll back admission"]
pub struct GuestPendingExit<
    'a,
    C: Copy + Ord,
    U: Clone,
    N: NativeProcessCustody,
    F: GuestProcessFailure,
> {
    reserved: GuestReservedExit<'a, C, U, N, F>,
    status: LinuxWaitStatus,
    effects: PreparedExitEffects<N::Member, N::Resources, N::Transaction>,
}
pub type PendingExitResult<'a, C, U, N, F> = Result<
    Box<GuestPendingExit<'a, C, U, N, F>>,
    GuestProcessError<<N as NativeProcessCustody>::Error>,
>;
impl<C: Copy + Ord, U: Clone, N: NativeProcessCustody, F: GuestProcessFailure>
    GuestPendingExit<'_, C, U, N, F>
{
    /// All fallible admission happens before publishing task state or topology.
    /// Resources can leave this custody only after successful publication.
    /// Return heap custody directly instead of an aggregate return buffer.
    // Unboxing at the call retains the topology/effects on the EL1 stack;
    // boxed custody reduces publish_exit + finish_exit by 384 compiled bytes.
    // Keep the boxed publication frame separate from finish_exit on EL1.
    #[allow(clippy::boxed_local)]
    #[inline(never)]
    pub fn publish(
        mut self: Box<Self>,
    ) -> Result<Box<GuestPublishedExit<N>>, GuestProcessError<N::Error>> {
        let task = self.reserved.task;
        let registry = self
            .reserved
            .registry
            .as_deref_mut()
            .unwrap_or_else(|| F::fail_process(GuestProcessInvariant::ExitCustodyLost(task)));
        let topology = self
            .reserved
            .topology
            .as_mut()
            .unwrap_or_else(|| F::fail_process(GuestProcessInvariant::ExitCustodyLost(task)));
        let permit = self
            .reserved
            .permit
            .as_ref()
            .unwrap_or_else(|| F::fail_process(GuestProcessInvariant::ExitCustodyLost(task)));
        let record = registry
            .tasks
            .get(&task.id)
            .ok_or(GuestProcessError::Unknown(task.id))?;
        let identity = record.wait_identity();
        let credentials = record
            .credentials_for(record.exit_tid)
            .map_err(|_| GuestProcessError::Stale(task))?;
        let observation = Zombie {
            key: record.metadata.key,
            namespace_pid: record.metadata.namespace_pid,
            container: record.metadata.container,
            parent: record.relations.parent(),
            process_group: record.metadata.identity.process_group,
            session: record.metadata.identity.session,
            namespace_process_group: record.metadata.namespace_process_group,
            namespace_session: record.metadata.namespace_session,
            status: self.status,
            ruid: (record.metadata.receipt_uid)(credentials.ruid),
            euid: (record.metadata.receipt_uid)(credentials.euid),
            rusage: record.native.own_rusage(),
            children_rusage: record.children_rusage,
            exit_signal: record.metadata.exit_signal,
            diagnostic_name: record.metadata.diagnostic_name.clone(),
        };
        let mut effects = registry
            .begin_prepared_exit_effects(task, topology, permit, self.effects)
            .map_err(GuestProcessError::Exit)?;
        let adopter = topology.adopter();
        // Move fields out of the boxed record in place, never a copy of the
        // whole record in this retained frame.
        let record = registry
            .tasks
            .remove(&task.id)
            .unwrap_or_else(|| F::fail_process(GuestProcessInvariant::ExitCustodyLost(task)))
            .state;
        registry.publish_exit_topology(topology);
        registry.retiring_tasks.insert(
            task.id,
            GuestRetiring {
                identity,
                state: record.custody,
            },
        );
        let retirement = Arc::new(AtomicBool::new(false));
        let receipt = GuestZombie {
            receipt: observation,
            claim: record.claim,
            retirement: Arc::clone(&retirement),
            autoreap: None,
        };
        let identity = (receipt.receipt.process_group, receipt.receipt.session);
        let publication = registry
            .publish_exit_receipt(task, topology, receipt, identity.0, identity.1)
            .unwrap_or_else(|_| F::fail_process(GuestProcessInvariant::ExitPublicationLost(task)));
        let released = registry
            .release_task_set(permit)
            .unwrap_or_else(|_| F::fail_process(GuestProcessInvariant::ExitReleaseLost(task)));
        let resources = effects.take_resources();
        let effects = effects
            .after_release(released)
            .unwrap_or_else(|_| F::fail_process(GuestProcessInvariant::ExitReleaseLost(task)));
        self.reserved.registry = None;
        Ok(Box::new(GuestPublishedExit {
            retirement: ExitRetirementPublication {
                task,
                readiness: retirement,
            },
            retiring: publication,
            effects,
            resources,
            adopter,
        }))
    }
}

pub struct GuestPublishedExit<N: NativeProcessCustody> {
    pub retirement: ExitRetirementPublication,
    pub retiring: GuestRetiring<N>,
    pub effects: ReadyExitEffects<N::Member>,
    pub adopter: Option<TaskKey>,
    resources: Option<N::Resources>,
}
impl<N: NativeProcessCustody> GuestPublishedExit<N> {
    pub fn take_resources(&mut self) -> Option<N::Resources> {
        self.resources.take()
    }
}

#[cfg(test)]
#[path = "process_owner_tests.rs"]
mod tests;
