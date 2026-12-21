//! Thread identity pool and thread ledger — stage L1 of the EL1 born-in-zone
//! thread lifecycle (`docs/superpowers/plans/2026-09-30-el1-thread-lifecycle.md`).
//!
//! The kernel graph stays the only authority for thread identity. Identities
//! are issued ahead of use into a per-task [`ThreadIdentityPool`] (a reserved
//! Linux tid, its PID-namespace visible id and an `RLIMIT_NPROC` uid credit);
//! every clone — whichever lane serves it — claims one entry. Credentials,
//! signal mask, affinity and the `ClonePlan` are NOT part of an entry: they are
//! bound when the claimed entry is prepared for publication.
//!
//! [`ThreadLedger`] is the registry-side half. It owns
//!
//! - the births recorded before publication, which [`ThreadLedger::settle`]
//!   publishes through the same `publish_reserved` body the host clone uses —
//!   and `Registry::settled` runs `settle` before it hands out the task graph,
//!   so no membership reader can observe a thread group without them;
//! - the `RLIMIT_NPROC` credits of claimed-but-unpublished clones, so the
//!   limit is exact for threads: published threads, claimed entries and born
//!   entries all count, and unclaimed pool credits are revoked by CAS under
//!   pressure rather than refusing a clone that Linux admits.
//!
//! `CARRICK_THREAD_POOL=0` keeps no standing entries: a clone finds the pool
//! empty and reserves its one entry at clone time, through the same code.

use carrick_el1_abi::Lifecycle;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use carrick_abi::NsUid;
use carrick_el1_abi::{EntryRef, EntryState};
use parking_lot::Mutex;

use super::core::{Kernel, KernelContext, RegistryState, TaskRecord};
use super::ids::LinuxTid;
use super::objects::{TaskRef, ThreadKey};
use super::operations::KernelOperationError;
use super::operations::thread::{PreparedThreadClone, PublicationLane};
use super::registry::{RegistryLock, ThreadReservation};
use crate::namespace::pid::PreparedNamespaceIdentity;

/// Exact-task admission custody while a host operation owns conflicting state.
#[derive(Debug)]
pub(super) struct BirthAdmissionGuard {
    page: Option<super::objects::ThreadLifecycleLease>,
    awaiting_exec_binding: bool,
}

impl BirthAdmissionGuard {
    pub(super) fn acquire(task: &super::objects::Task) -> Result<Self, KernelOperationError> {
        Self::acquire_after_gate_read(task, || {})
    }

    fn acquire_after_gate_read(
        task: &super::objects::Task,
        after_gate_read: impl FnOnce(),
    ) -> Result<Self, KernelOperationError> {
        Self::acquire_page(
            task.key().id,
            task.shared().pending_signals().lifecycle_lease(),
            after_gate_read,
        )
    }

    fn acquire_page(
        task: super::ids::TaskId,
        page: super::objects::ThreadLifecycleLease,
        after_gate_read: impl FnOnce(),
    ) -> Result<Self, KernelOperationError> {
        if page.gate().is_terminal() {
            return Err(KernelOperationError::LifecycleAdmissionBusy(task));
        }
        if !page.serves_threads() || page.gate() == carrick_el1_abi::GateState::HostOnly {
            return Ok(Self {
                page: None,
                awaiting_exec_binding: false,
            });
        }
        after_gate_read();
        let awaiting_exec_binding = page.gate() == carrick_el1_abi::GateState::AwaitingExecBinding;
        let close = if awaiting_exec_binding {
            page.close_awaiting_exec_binding()
        } else {
            page.close_for_fork()
        };
        match close {
            Ok(()) => {}
            Err(carrick_el1_abi::GateState::HostOnly) => {
                return Ok(Self {
                    page: None,
                    awaiting_exec_binding: false,
                });
            }
            Err(_) => return Err(KernelOperationError::LifecycleAdmissionBusy(task)),
        }
        let guard = Self {
            page: Some(page),
            awaiting_exec_binding,
        };
        if guard
            .page
            .as_ref()
            .is_some_and(|page| page.claimed_count() != 0)
        {
            return Err(KernelOperationError::LifecycleAdmissionBusy(task));
        }
        Ok(guard)
    }

    pub(super) fn keep_closed(&mut self) {
        if let Some(page) = self.page.take() {
            let _ = page.await_exec_binding();
        }
    }
}

impl Drop for BirthAdmissionGuard {
    fn drop(&mut self) {
        if let Some(page) = self.page.take() {
            if self.awaiting_exec_binding {
                let _ = page.await_exec_binding();
            } else {
                let _ = page.reopen_after_fork();
            }
        }
    }
}

/// Retains the neutral publication claim through all host registry/resource
/// rollback, then notifies the exact parked Closing continuation.
pub(super) struct HostForkPublication {
    claim:
        Option<carrick_core::terminal::ForkPublicationClaim<super::objects::ThreadLifecycleLease>>,
    page: super::objects::ThreadLifecycleLease,
}
impl HostForkPublication {
    pub(super) fn acquire(
        page: super::objects::ThreadLifecycleLease,
        task: super::ids::TaskId,
    ) -> Result<Self, KernelOperationError> {
        let mut publication = Self { claim: None, page };
        publication.claim = Some(
            carrick_core::terminal::ForkPublicationClaim::acquire(publication.page.clone())
                .map_err(|_| KernelOperationError::LifecycleAdmissionBusy(task))?,
        );
        Ok(publication)
    }
    pub(super) fn validate(&self, task: super::ids::TaskId) -> Result<(), KernelOperationError> {
        if self.claim.as_ref().is_some_and(|claim| claim.admitted()) {
            Ok(())
        } else {
            Err(KernelOperationError::LifecycleAdmissionBusy(task))
        }
    }
}
impl Drop for HostForkPublication {
    fn drop(&mut self) {
        drop(self.claim.take());
        wake_exit_channel(&self.page);
    }
}

/// Deliver the exit-channel wake a rolled-back host-birth claim owes. Call
/// with no registry or bucket lock held; the token proves the claim that
/// Closing may have parked on is gone.
pub(super) fn deliver_owed_exit_wake(
    page: &carrick_el1_abi::ThreadLifecyclePage,
    _owed: carrick_el1_abi::OwedExitWake,
) {
    wake_exit_channel(page);
}

/// Wake a closing owner parked on its published exit channel, if any. Its
/// readiness check authenticates every receipt; a wake only offers a recheck.
fn wake_exit_channel(page: &carrick_el1_abi::ThreadLifecyclePage) {
    if let Some((mm, address)) = page.exit_wait()
        && let Some(address) = std::num::NonZeroU64::new(address)
    {
        let _ = crate::el1_zone::wake_exit_wait_channel(mm, address);
    }
}

/// VM-free witnesses hold the production admission guard on their actual page.
#[cfg(feature = "test-support")]
pub struct TestBirthAdmissionGuard(BirthAdmissionGuard);
#[cfg(feature = "test-support")]
impl TestBirthAdmissionGuard {
    pub(in crate::kernel) fn acquire(
        task: super::ids::TaskId,
        page: super::objects::ThreadLifecycleLease,
    ) -> Result<Self, KernelOperationError> {
        BirthAdmissionGuard::acquire_page(task, page, || {}).map(Self)
    }
    pub fn keep_closed(&mut self) {
        self.0.keep_closed();
    }
}

impl Kernel {
    /// Hold exact-process birth admission across a seccomp authority change.
    /// Failed installations restore admission; successful ones permanently
    /// decline lifecycle service and release unused pre-filter capacity.
    pub(crate) fn with_seccomp_admission<T, E>(
        &self,
        context: &KernelContext,
        install: impl FnOnce() -> Result<T, E>,
    ) -> Result<Result<T, E>, KernelOperationError> {
        let _admission = BirthAdmissionGuard::acquire(context.task())?;
        {
            // Consume every birth completed before the close before the new
            // filter can become authoritative.
            let state = self.registry().settled().read();
            super::operations::ensure_task_unreserved(&state, context.task().key().id)?;
            state
                .tasks
                .get(&context.task().key().id)
                .filter(|record| record.task.key() == context.task().key())
                .ok_or(KernelOperationError::UnknownTask(context.task().key().id))?;
        }
        let result = install();
        if result.is_err() {
            return Ok(result);
        }
        context
            .task()
            .shared()
            .pending_signals()
            .lifecycle_lease()
            .decline_to_host();
        let state = self.registry().settled().read();
        if let Some(record) = state
            .tasks
            .get(&context.task().key().id)
            .filter(|record| record.task.key() == context.task().key())
        {
            record.thread_pool.revoke_unused();
        }
        Ok(result)
    }
}

/// Standing entries per multi-threaded task when the pool is on. Four covers
/// the common libc/Go worker fan-out without reserving a visible gap in the
/// tid space for a single-threaded process: a pool is primed only after the
/// task's first thread clone.
pub use carrick_core::lifecycle::stock::DEFAULT_THREAD_POOL_DEPTH;

/// `CARRICK_THREAD_POOL=0` (exactly) turns the standing reserve off.
fn pool_depth_from_env() -> usize {
    static DEPTH: OnceLock<usize> = OnceLock::new();
    *DEPTH.get_or_init(|| match std::env::var("CARRICK_THREAD_POOL") {
        Ok(value) if value == "0" => 0,
        _ => DEFAULT_THREAD_POOL_DEPTH,
    })
}

/// The exact kernel-issued identity of a thread: a reserved tid and serial
/// that adoption must retain, plus the prepared visible id in a PID namespace.
#[derive(Debug)]
pub(crate) struct ThreadIdentity {
    pub(crate) key: ThreadKey,
    pub(crate) reservation: ThreadReservation,
    pub(crate) pid_identity: Option<PreparedNamespaceIdentity>,
}

impl ThreadIdentity {
    /// Reserve a fresh identity for a thread of `task`.
    fn reserve(kernel: &Kernel, task: &TaskRef) -> Result<Self, KernelOperationError> {
        let (tid, reservation) = kernel.ids().reserve_thread()?;
        let pid_identity = match task.pid_ns_region() {
            Some(region) => {
                let internal = u32::try_from(tid.raw())
                    .map_err(|_| KernelOperationError::PidNamespaceMembership(task.key().id))?;
                let parent_id = u32::try_from(task.key().id.raw())
                    .map_err(|_| KernelOperationError::PidNamespaceMembership(task.key().id))?;
                Some(region.reserve_identity(kernel.ids(), internal, parent_id)?)
            }
            None => None,
        };
        Ok(Self {
            key: ThreadKey {
                tid,
                serial: kernel.object_ids().thread_serial()?,
            },
            reservation,
            pid_identity,
        })
    }
}

#[derive(Debug)]
struct PooledThreadIdentity {
    entry: EntryRef,
    control: super::objects::ThreadControlLease,
    /// The real uid this entry's `RLIMIT_NPROC` credit is charged to.
    credit: NsUid,
    identity: ThreadIdentity,
    birth_resources: super::objects::ReservedThreadResources,
    retirement: super::thread_retirement::RetirementReservation,
    revisions: super::revision_capacity::RevisionReservation,
    adoption: Option<super::thread_adoption::ThreadBirthAdoptionReservation>,
}

impl PooledThreadIdentity {
    fn page(&self) -> super::objects::ThreadLifecycleLease {
        self.control.lifecycle()
    }
    fn state(&self) -> EntryState {
        self.page()
            .state(self.entry.index())
            .filter(|(generation, _)| *generation == self.entry.generation())
            .map_or(EntryState::Revoked, |(_, state)| state)
    }
}

/// One task's standing thread identities. It lives in the task's registry
/// record, so a task that leaves the live set drops its pool — and every
/// reserved tid in it — with the record; no exit path has to remember it.
#[derive(Debug, Default)]
pub(crate) struct ThreadIdentityPool {
    entries: Mutex<VecDeque<PooledThreadIdentity>>,
    published: Mutex<Vec<PublishedAbiThread>>,
}

#[derive(Debug)]
struct PendingNativeAbiReap {
    ticket: carrick_core::terminal::NativeAbiReap,
    control: super::objects::ThreadControlLease,
}

/// Unique custody transferred from birth settlement to either retirement lane.
#[derive(Debug)]
pub(in crate::kernel) struct PublishedAbiThread {
    pub(in crate::kernel) entry: EntryRef,
    pub(in crate::kernel) control: super::objects::ThreadControlLease,
    pub(in crate::kernel) storage: super::thread_retirement::RetirementReservation,
    pub(in crate::kernel) revisions: super::revision_capacity::RevisionReservation,
    pub(in crate::kernel) adoption: Option<super::thread_adoption::ThreadBirthAdoptionReservation>,
}

impl ThreadIdentityPool {
    pub(super) fn revoke_unused(&self) {
        self.entries.lock().retain(|entry| {
            carrick_core::lifecycle::revoke_unborn_control(
                &*entry.page(),
                entry.entry,
                &*entry.control,
            )
            .is_err()
        });
    }

    fn take_adoption(
        &self,
        key: super::objects::ThreadKey,
    ) -> Option<super::thread_adoption::ThreadBirthAdoptionReservation> {
        self.published
            .lock()
            .iter_mut()
            .find(|owned| owned.control.identity().1 == key)?
            .adoption
            .take()
    }

    pub(in crate::kernel) fn take_published(
        &self,
        key: super::objects::ThreadKey,
    ) -> Option<PublishedAbiThread> {
        let mut published = self.published.lock();
        let index = published
            .iter()
            .position(|owned| owned.control.identity().1 == key)?;
        Some(published.swap_remove(index))
    }

    fn take_births(&self) -> Vec<(PooledThreadIdentity, carrick_el1_abi::BornRecord)> {
        let mut entries = self.entries.lock();
        let mut births = Vec::new();
        let mut index = 0;
        while index < entries.len() {
            let candidate = &entries[index];
            if matches!(
                candidate.state(),
                EntryState::Born | EntryState::ExitingBorn | EntryState::ExitedInZone
            ) {
                let born = candidate
                    .page()
                    .born_record(candidate.entry)
                    .unwrap_or_else(|| {
                        carrick_fatal::carrick_fatal!("thread::ledger", "Born entry lost payload")
                    });
                let identity = entries.remove(index).unwrap_or_else(|| {
                    carrick_fatal::carrick_fatal!("thread::ledger", "Born entry lost custody")
                });
                births.push((identity, born));
            } else {
                index += 1;
            }
        }
        births
    }
    /// Claim the oldest standing entry. FIFO keeps successive thread tids
    /// ascending exactly as a clone-time reservation would issue them.
    fn claim(&self) -> Option<(ThreadIdentity, super::objects::ThreadControlLease)> {
        let mut entries = self.entries.lock();
        // Host consumption and guest claim arbitrate on the same ABI CAS.
        // A guest-owned entry remains in custody until birth settlement.
        let index = entries.iter().position(|entry| {
            carrick_core::lifecycle::revoke_unborn_control(
                &*entry.page(),
                entry.entry,
                &*entry.control,
            )
            .is_ok()
        })?;
        entries
            .remove(index)
            .map(|entry| (entry.identity, entry.control))
    }

    fn len(&self) -> usize {
        self.entries
            .lock()
            .iter()
            .filter(|entry| entry.state() == EntryState::Reserved)
            .count()
    }

    fn credits(&self, uid: Option<NsUid>) -> usize {
        self.entries
            .lock()
            .iter()
            .filter(|entry| {
                matches!(
                    entry.state(),
                    EntryState::Reserved
                        | EntryState::Claimed
                        | EntryState::Born
                        | EntryState::ExitingBorn
                        | EntryState::ExitedInZone
                ) && uid.is_none_or(|uid| entry.credit == uid)
            })
            .count()
    }

    /// Revoke every unclaimed credit charged to `uid`; returns how many.
    fn revoke(&self, uid: NsUid) -> usize {
        let mut entries = self.entries.lock();
        let revoked = entries
            .iter()
            .filter(|entry| {
                entry.credit == uid
                    && carrick_core::lifecycle::revoke_unborn_control(
                        &*entry.page(),
                        entry.entry,
                        &*entry.control,
                    )
                    .is_ok()
            })
            .count();
        entries.retain(|entry| entry.state() != EntryState::Revoked);
        revoked
    }

    fn push(&self, kernel: &Kernel, state: &RegistryState, task: &TaskRef, credit: NsUid) -> bool {
        let page = task.shared().pending_signals().lifecycle_lease();
        let mut entries = self.entries.lock();
        // Only this pool publishes host stock. Hold its lock from slot
        // selection through publication so concurrent refillers cannot spend
        // identities on the same slot. Refuse before allocating any identity
        // or credit if ring stock admission is in flight or committed (#4114).
        if !page.allows_host_stock() {
            return false;
        }
        let Some(index) = page.first_stockable() else {
            return false;
        };
        if entries.try_reserve(1).is_err()
            || self
                .published
                .lock()
                .try_reserve(entries.len() + 1)
                .is_err()
        {
            return false;
        }
        // Keep identity issuance ahead of the credentials reservation:
        // both can draw serials from the same kernel source.
        let Ok(identity) = ThreadIdentity::reserve(kernel, task) else {
            return false;
        };
        let Ok(birth_resources) =
            super::objects::ReservedThreadResources::reserve(kernel.object_ids())
        else {
            return false;
        };
        let Ok(retirement) = state.retired_threads.reserve() else {
            return false;
        };
        let Some(record) = state.tasks.get(&task.key().id) else {
            return false;
        };
        let Some(revisions) = task.reserve_thread_revisions(record.revision) else {
            return false;
        };
        let adoption = match task.thread_adoption_factory() {
            Some(factory) => {
                let Some(reservation) = factory.reserve(identity.key) else {
                    return false;
                };
                if reservation.owner() != task.key() || reservation.thread() != identity.key {
                    drop(entries);
                    return false;
                }
                Some(reservation)
            }
            None => None,
        };
        let control = task.allocate_thread_control(identity.key);
        let visible_tid = identity
            .pid_identity
            .as_ref()
            .map_or(identity.key.tid.raw() as u32, |id| id.visible_id());
        if !control.publish_visible_tid(visible_tid) {
            drop(entries);
            return false;
        }
        let thread_creds = task.process_credentials();
        control.publish_credentials(carrick_sched_core::ZoneCredentials {
            ruid: thread_creds.ruid().raw(),
            euid: thread_creds.euid().raw(),
            suid: thread_creds.suid().raw(),
            rgid: thread_creds.rgid().raw(),
            egid: thread_creds.egid().raw(),
            sgid: thread_creds.sgid().raw(),
        });
        let Ok(entry) = page.stock(
            index,
            carrick_el1_abi::EntryIdentity {
                tid: identity.key.tid.raw() as u32,
                visible_tid,
                thread_serial: identity.key.serial.raw(),
                birth: carrick_el1_abi::BirthSerial::of_task(task.key().serial),
                uid_credit: u64::from(credit.raw()),
            },
        ) else {
            drop(entries);
            return false;
        };
        if adoption.is_some()
            && task
                .thread_adoption_factory()
                .is_some_and(|factory| factory.executable_births())
        {
            control.register_birth_entry(entry);
        }
        entries.push_back(PooledThreadIdentity {
            entry,
            control,
            credit,
            identity,
            birth_resources,
            retirement,
            revisions,
            adoption,
        });
        true
    }

    /// Tids currently standing in this pool (diagnostics and tests).
    fn tids(&self) -> Vec<LinuxTid> {
        self.entries
            .lock()
            .iter()
            .filter(|entry| entry.state() == EntryState::Reserved)
            .map(|entry| entry.identity.key.tid)
            .collect()
    }
}

type InFlightCounts = Arc<Mutex<BTreeMap<NsUid, usize>>>;

/// One claimed-or-born clone's `RLIMIT_NPROC` charge. It is released when the
/// thread publishes (under the registry write lock, in the same critical
/// section that inserts the thread claim that takes over the count) or when
/// the clone fails and the owner drops.
#[derive(Debug)]
pub(crate) struct NprocCredit {
    uid: NsUid,
    counts: InFlightCounts,
}

impl Drop for NprocCredit {
    fn drop(&mut self) {
        let mut counts = self.counts.lock();
        if let Some(count) = counts.get_mut(&self.uid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.uid);
            }
        }
    }
}

/// A pool entry a clone has claimed, with its `RLIMIT_NPROC` charge.
#[derive(Debug)]
pub(crate) struct ClaimedThreadIdentity {
    pub(crate) identity: ThreadIdentity,
    pub(crate) credit: NprocCredit,
    pub(crate) control: Option<super::objects::ThreadControlLease>,
}

/// Registry-side thread lifecycle ledger. See the module documentation.
#[derive(Debug)]
pub struct ThreadLedger {
    depth: AtomicUsize,
    /// Births recorded but not yet settled. Incremented under `births`,
    /// decremented only after the births are published, so a reader that
    /// loads zero knows every earlier birth is in the graph.
    pending: AtomicUsize,
    births: Mutex<Vec<PreparedThreadClone>>,
    native_reaps: Mutex<Vec<PendingNativeAbiReap>>,
    /// Serializes settlement: a reader that sees `pending > 0` waits here for
    /// the settler that took the births to finish publishing them.
    settling: Mutex<()>,
    in_flight: InFlightCounts,
    activity: super::objects::ThreadLedgerActivityLease,
    kernel: OnceLock<Weak<Kernel>>,
}

impl ThreadLedger {
    pub(in crate::kernel) fn reserve_native_reap(
        &self,
    ) -> Result<(), std::collections::TryReserveError> {
        self.native_reaps.lock().try_reserve(1)
    }
    pub(in crate::kernel) fn defer_native_reap(
        &self,
        ticket: carrick_core::terminal::NativeAbiReap,
        control: super::objects::ThreadControlLease,
    ) {
        self.native_reaps
            .lock()
            .push(PendingNativeAbiReap { ticket, control });
    }
    fn settle_native_reaps(&self) -> Result<(), carrick_core::terminal::NativeAbiReapError> {
        let mut pending = self.native_reaps.lock();
        let mut index = 0;
        while index < pending.len() {
            let reap = &pending[index];
            let page = reap.control.lifecycle();
            if reap.ticket.settle(&*page, &*reap.control)? {
                pending.swap_remove(index);
            } else {
                index += 1;
            }
        }
        Ok(())
    }

    pub(crate) fn for_root(page: &super::objects::ThreadLifecycleLease) -> Self {
        let activity = super::objects::ThreadLedgerActivityLease::for_page(page);
        page.bind_activity(activity.clone());
        Self {
            depth: AtomicUsize::new(pool_depth_from_env()),
            pending: AtomicUsize::new(0),
            births: Mutex::new(Vec::new()),
            native_reaps: Mutex::new(Vec::new()),
            settling: Mutex::new(()),
            in_flight: Arc::default(),
            activity,
            kernel: OnceLock::new(),
        }
    }
    pub(crate) fn bind_kernel(&self, kernel: &Arc<Kernel>) {
        if self.kernel.set(Arc::downgrade(kernel)).is_err() {
            carrick_fatal::carrick_fatal!("thread::ledger", "ledger kernel bound twice");
        }
    }
    pub(crate) fn activity(&self) -> super::objects::ThreadLedgerActivityLease {
        self.activity.clone()
    }

    /// Standing entries a multi-threaded task keeps.
    pub fn pool_depth(&self) -> usize {
        self.depth.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_pool_depth_for_test(&self, depth: usize) {
        self.depth.store(depth, Ordering::Relaxed);
    }

    /// Births recorded and not yet settled.
    pub fn pending_births(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }

    /// Record a thread that exists before its publication. The next
    /// `Registry::settled` publishes it through `publish_reserved`.
    pub(in crate::kernel) fn record_birth(&self, prepared: PreparedThreadClone) {
        let mut births = self.births.lock();
        births.push(prepared);
        self.pending.fetch_add(1, Ordering::AcqRel);
        self.activity.announce();
    }

    /// Publish every recorded birth. With nothing pending this is one load.
    pub(super) fn settle(&self, lock: &RegistryLock) {
        if self.activity.pending() == 0 {
            return;
        }
        let ledger_failed = |reason: core::fmt::Arguments<'_>| -> ! {
            carrick_fatal::carrick_fatal!("thread::ledger", "{reason}")
        };
        let settling = self.settling.lock();
        let births = std::mem::take(&mut *self.births.lock());
        let count = births.len();
        let mut published = Vec::with_capacity(count);
        let mut abi_count = 0;
        let mut exited = Vec::new();
        {
            let mut state = lock.write();
            self.settle_native_reaps().unwrap_or_else(|error| {
                ledger_failed(format_args!(
                    "native ABI reap lost exact custody: {error:?}"
                ))
            });
            for birth in births {
                // A birth whose task left the live set before settlement is
                // dropped, which cancels it; there is nothing to publish into.
                published.push(birth.publish_reserved(&mut state, PublicationLane::Settle));
            }
            let kernel = self
                .kernel
                .get()
                .and_then(Weak::upgrade)
                .unwrap_or_else(|| ledger_failed(format_args!("pending ledger lost kernel owner")));
            let tasks: Vec<_> = state.tasks.keys().copied().collect();
            for task_id in tasks {
                let Some(record) = state.tasks.get(&task_id) else {
                    continue;
                };
                let mut born = record.thread_pool.take_births();
                while !born.is_empty() {
                    let mut progress = false;
                    let mut index = 0;
                    while index < born.len() {
                        let (pooled, birth) = &born[index];
                        let caller_tid = i32::try_from(birth.caller_task)
                            .ok()
                            .and_then(|tid| LinuxTid::from_abi_positive(tid).ok())
                            .unwrap_or_else(|| {
                                carrick_fatal::carrick_fatal!(
                                    "thread::ledger",
                                    "Born caller tid invalid"
                                )
                            });
                        let record = state.tasks.get(&task_id).unwrap_or_else(|| {
                            carrick_fatal::carrick_fatal!(
                                "thread::ledger",
                                "Born task lost registry custody"
                            )
                        });
                        let Some(caller) = record.task.thread(caller_tid) else {
                            index += 1;
                            continue;
                        };
                        if caller.key().serial.raw() != birth.caller_serial {
                            carrick_fatal::carrick_fatal!(
                                "thread::ledger",
                                "Born caller generation mismatch"
                            );
                        }
                        let parent = KernelContext::from_parts(
                            kernel.clone(),
                            record.task.clone(),
                            caller.clone(),
                            record.task.shared(),
                            caller.resources(),
                            record.revision,
                        );
                        let control = pooled.control.clone();
                        let entry = pooled.entry;
                        let (mut pooled, birth) = born.remove(index);
                        *self.in_flight.lock().entry(pooled.credit).or_default() += 1;
                        let claimed = ClaimedThreadIdentity {
                            identity: pooled.identity,
                            credit: NprocCredit {
                                uid: pooled.credit,
                                counts: self.in_flight.clone(),
                            },
                            control: Some(control.clone()),
                        };
                        let prepared = kernel
                            .prepare_abi_thread_birth(
                                &parent,
                                claimed,
                                birth,
                                pooled.birth_resources,
                            )
                            .unwrap_or_else(|error| {
                                carrick_fatal::carrick_fatal!(
                                    "thread::ledger",
                                    "ABI birth prepare failed: error={error}"
                                )
                            });
                        let publication = prepared.publish_reserved(
                            &mut state,
                            PublicationLane::AbiBorn(&mut pooled.revisions),
                        );
                        if let Some(error) = publication.error() {
                            carrick_fatal::carrick_fatal!(
                                "thread::ledger",
                                "ABI birth publication failed: error={error}"
                            );
                        }
                        match control.lifecycle().publish(entry) {
                            Ok(())
                            | Err(carrick_el1_abi::TransitionError::WrongState(
                                EntryState::ExitedInZone,
                            )) => {}
                            Err(error) => carrick_fatal::carrick_fatal!(
                                "thread::ledger",
                                "ABI birth state failed: error={error:?}"
                            ),
                        }
                        state
                            .tasks
                            .get(&task_id)
                            .unwrap_or_else(|| {
                                carrick_fatal::carrick_fatal!(
                                    "thread::ledger",
                                    "published birth lost task"
                                )
                            })
                            .thread_pool
                            .published
                            .lock()
                            .push(PublishedAbiThread {
                                entry,
                                control,
                                storage: pooled.retirement,
                                revisions: pooled.revisions,
                                adoption: pooled.adoption,
                            });
                        published.push(publication);
                        abi_count += 1;
                        progress = true;
                    }
                    if !progress {
                        carrick_fatal::carrick_fatal!(
                            "thread::ledger",
                            "Born caller dependency has no live authority"
                        );
                    }
                }
                let pool = &state
                    .tasks
                    .get(&task_id)
                    .unwrap_or_else(|| {
                        carrick_fatal::carrick_fatal!("thread::ledger", "exit task disappeared")
                    })
                    .thread_pool;
                let mut exits = Vec::new();
                {
                    let mut owned = pool.published.lock();
                    let mut index = 0;
                    while index < owned.len() {
                        let PublishedAbiThread { entry, control, .. } = &owned[index];
                        if control.lifecycle().state(entry.index())
                            == Some((entry.generation(), EntryState::ExitedInZone))
                        {
                            exits.push(owned.swap_remove(index));
                        } else {
                            index += 1;
                        }
                    }
                }
                for PublishedAbiThread {
                    entry,
                    control,
                    storage: retirement,
                    revisions,
                    adoption: _,
                } in exits
                {
                    let record = state.tasks.get(&task_id).unwrap_or_else(|| {
                        carrick_fatal::carrick_fatal!("thread::ledger", "exit lost task")
                    });
                    let thread = record
                        .task
                        .thread(control.identity().1.tid)
                        .filter(|thread| thread.key() == control.identity().1)
                        .unwrap_or_else(|| {
                            carrick_fatal::carrick_fatal!(
                                "thread::ledger",
                                "exit lost exact thread"
                            )
                        });
                    let context = KernelContext::from_parts(
                        kernel.clone(),
                        record.task.clone(),
                        thread.clone(),
                        record.task.shared(),
                        thread.resources(),
                        record.revision,
                    );
                    kernel
                        .retire_thread_in_registry(
                            &context,
                            &mut state,
                            super::operations::exit::ThreadRetirementLane::ExitedInZone {
                                storage: retirement,
                                revisions,
                            },
                            None,
                            &mut None,
                        )
                        .unwrap_or_else(|error| {
                            carrick_fatal::carrick_fatal!(
                                "thread::ledger",
                                "EL1 graph exit failed: error={error}"
                            )
                        });
                    control.lifecycle().reap(entry).unwrap_or_else(|error| {
                        carrick_fatal::carrick_fatal!(
                            "thread::ledger",
                            "EL1 exit reaping failed: error={error:?}"
                        )
                    });
                    exited.push(context);
                    abi_count += 1;
                }
                if let Some(record) = state.tasks.get(&task_id)
                    && record
                        .task
                        .thread_adoption_factory()
                        .is_some_and(|factory| factory.executable_births())
                    && let Some(thread) = record.task.threads().into_iter().next()
                    && thread.control_lease().lifecycle().serves_threads()
                {
                    let context = KernelContext::from_parts(
                        kernel.clone(),
                        record.task.clone(),
                        thread.clone(),
                        record.task.shared(),
                        thread.resources(),
                        record.revision,
                    );
                    self.replenish(&kernel, &state, &context);
                }
            }
        }
        self.pending.fetch_sub(count, Ordering::AcqRel);
        self.activity
            .complete(count as u64 + abi_count)
            .unwrap_or_else(|pending| {
                carrick_fatal::carrick_fatal!(
                    "thread::ledger",
                    "ledger activity underflow: pending={pending}"
                )
            });
        drop(settling);
        // After-lock work runs with neither the registry lock nor the settle
        // gate held: reservation-change subscribers read the registry.
        // Failed births also retain their reservation until this point: its
        // rollback enters Registry::settled and can acquire the settle gate.
        // Dropping the published clone opens its start gate — a birth has
        // already happened, so publication has nothing left to wait for; the
        // lane that runs it adopts it from the registry by `ThreadKey`.
        for publication in published {
            drop(publication.finish());
        }
        for context in exited {
            context
                .kernel()
                .finish_thread_retirement(&context, &context.resources().files());
        }
    }

    /// Claim an identity for a clone by `parent` and charge its
    /// `RLIMIT_NPROC` credit. The caller holds the registry read lock taken
    /// through a settled view and has validated `record` as the parent task.
    pub(in crate::kernel) fn claim(
        &self,
        kernel: &Kernel,
        state: &RegistryState,
        record: &TaskRecord,
        parent: &KernelContext,
    ) -> Result<ClaimedThreadIdentity, KernelOperationError> {
        // Take the entry before admission so its own unclaimed credit is not
        // counted against it.
        let claimed = record.thread_pool.claim();
        let credit = self.admit_thread(state, parent)?;
        let (identity, control) = match claimed {
            Some((identity, control)) => (identity, Some(control)),
            None => (ThreadIdentity::reserve(kernel, &record.task)?, None),
        };
        Ok(ClaimedThreadIdentity {
            identity,
            credit,
            control,
        })
    }

    /// Bring `task`'s pool back to depth after a publication. Each new entry
    /// carries a credit for `uid`; the pool stops filling rather than hold a
    /// credit the uid's limit cannot cover.
    pub(in crate::kernel) fn replenish(
        &self,
        kernel: &Kernel,
        state: &RegistryState,
        publisher: &KernelContext,
    ) {
        let depth = self.pool_depth();
        let page = publisher.thread().control_lease().lifecycle();
        // A page the ring's native stock owner claimed or admitted is that
        // owner's alone (#4114): stocking it here would hand EL1's entries a
        // second owner and a second growth path.
        if depth == 0
            || page.gate() != carrick_el1_abi::GateState::Open
            || !page.allows_host_stock()
        {
            return;
        }
        let Some(record) = state.tasks.get(&publisher.task().key().id) else {
            return;
        };
        if record.task.key() != publisher.task().key()
            || !record.task.container().accepts_new_tasks()
        {
            return;
        }
        let uid = publisher.resources.credentials().ruid();
        let limit = nproc_limit(publisher);
        struct Stock<'a> {
            kernel: &'a Kernel,
            state: &'a RegistryState,
            ledger: &'a ThreadLedger,
            record: &'a TaskRecord,
            uid: NsUid,
            limit: Option<usize>,
            page: super::objects::ThreadLifecycleLease,
        }
        impl carrick_core::lifecycle::stock::ThreadStock for Stock<'_> {
            fn page(&self) -> &dyn Lifecycle {
                &*self.page
            }
            fn standing(&self) -> usize {
                self.record.thread_pool.len()
            }
            fn reserve_and_stock(&mut self) -> bool {
                if let Some(limit) = self.limit {
                    let in_flight = self.ledger.in_flight.lock();
                    if nproc_count(self.state, &in_flight, self.uid, limit)
                        .is_some_and(|count| count >= limit)
                    {
                        return false;
                    }
                }
                self.record
                    .thread_pool
                    .push(self.kernel, self.state, &self.record.task, self.uid)
            }
        }
        carrick_core::lifecycle::stock::replenish(
            &mut Stock {
                kernel,
                state,
                ledger: self,
                record,
                uid,
                limit,
                page: publisher.thread().control_lease().lifecycle(),
            },
            depth,
        );
    }

    /// `RLIMIT_NPROC` admission for one thread clone; see [`nproc_verdict`].
    fn admit_thread(
        &self,
        state: &RegistryState,
        caller: &KernelContext,
    ) -> Result<NprocCredit, KernelOperationError> {
        let uid = caller.resources.credentials().ruid();
        let mut in_flight = self.in_flight.lock();
        if let Some(limit) = nproc_limit(caller) {
            nproc_verdict(state, &in_flight, uid, limit)?;
        }
        *in_flight.entry(uid).or_default() += 1;
        drop(in_flight);
        Ok(NprocCredit {
            uid,
            counts: Arc::clone(&self.in_flight),
        })
    }

    /// `RLIMIT_NPROC` admission for a fork, which publishes under the
    /// registry write lock and so needs no in-flight credit of its own.
    pub(in crate::kernel) fn admit_fork(
        &self,
        state: &RegistryState,
        caller: &KernelContext,
    ) -> Result<(), KernelOperationError> {
        let Some(limit) = nproc_limit(caller) else {
            return Ok(());
        };
        let in_flight = self.in_flight.lock();
        nproc_verdict(
            state,
            &in_flight,
            caller.resources.credentials().ruid(),
            limit,
        )
    }

    /// Claimed or born clones charged to `uid` that have not published.
    pub fn in_flight_threads(&self, uid: NsUid) -> usize {
        self.in_flight.lock().get(&uid).copied().unwrap_or(0)
    }
}

/// The soft `RLIMIT_NPROC` that binds `caller`, or `None` when the caller is
/// exempt.
///
/// setrlimit(2), `RLIMIT_NPROC`: a limit on the number of extant processes —
/// on Linux, threads — for the caller's REAL user ID; while the count is
/// greater than or equal to the limit, fork(2) fails with `EAGAIN` (clone(2)
/// documents the same `EAGAIN` for thread creation, "too many processes are
/// already running; see fork(2)"). The limit is not enforced for a caller
/// with `CAP_SYS_ADMIN` or `CAP_SYS_RESOURCE`, or with real user ID 0 — the
/// root exemption was also measured against the native-arm64 Docker oracle on
/// 2026-08-26 (default capability set, no `CAP_SYS_ADMIN`/`CAP_SYS_RESOURCE`,
/// soft limit 3: twelve live children, no `EAGAIN`).
fn nproc_limit(caller: &KernelContext) -> Option<usize> {
    if caller.resources.credentials().ruid() == NsUid::ROOT {
        return None;
    }
    let limit = caller
        .task()
        .rlimit(carrick_abi::LinuxResource::Nproc)
        .rlim_cur;
    if limit == carrick_abi::LINUX_RLIM_INFINITY {
        return None;
    }
    let caps = caller.task().caps();
    if caps.has_effective(crate::namespace::process::CAP_SYS_ADMIN)
        || caps.has_effective(crate::namespace::process::CAP_SYS_RESOURCE)
    {
        return None;
    }
    Some(usize::try_from(limit).unwrap_or(usize::MAX))
}

/// Threads charged to `uid`: published thread claims whose thread's real uid
/// is `uid`, claimed and born clones, and unclaimed pool credits. `None`
/// means the whole graph holds fewer than `limit` threads, so no uid can be at
/// the limit and no per-thread credentials were read.
fn nproc_count(
    state: &RegistryState,
    in_flight: &BTreeMap<NsUid, usize>,
    uid: NsUid,
    limit: usize,
) -> Option<usize> {
    let total = state
        .tasks
        .values()
        .map(|record| record.thread_claims.len() + record.thread_pool.credits(None))
        .sum::<usize>()
        + in_flight.values().sum::<usize>();
    if total < limit {
        return None;
    }
    Some(published_threads(state, uid) + claimed(in_flight, uid) + pooled_credits(state, uid))
}

fn published_threads(state: &RegistryState, uid: NsUid) -> usize {
    state
        .tasks
        .values()
        .flat_map(|record| {
            record
                .thread_claims
                .keys()
                .filter_map(|tid| record.task.thread(*tid))
        })
        .filter(|thread| thread.resources().credentials().ruid() == uid)
        .count()
}

fn claimed(in_flight: &BTreeMap<NsUid, usize>, uid: NsUid) -> usize {
    in_flight.get(&uid).copied().unwrap_or(0)
}

fn pooled_credits(state: &RegistryState, uid: NsUid) -> usize {
    state
        .tasks
        .values()
        .map(|record| record.thread_pool.credits(Some(uid)))
        .sum()
}

/// Exact `RLIMIT_NPROC` verdict for one new thread of `uid`. The caller holds
/// the registry lock (read or write) and the in-flight map, so publications
/// and competing admissions cannot interleave. Unclaimed pool credits are
/// promises, not threads: at the limit they are revoked (by CAS, so a
/// concurrent claimer either wins its entry first or loses it) before a
/// clone is refused.
fn nproc_verdict(
    state: &RegistryState,
    in_flight: &BTreeMap<NsUid, usize>,
    uid: NsUid,
    limit: usize,
) -> Result<(), KernelOperationError> {
    let Some(count) = nproc_count(state, in_flight, uid, limit) else {
        return Ok(());
    };
    if count < limit {
        return Ok(());
    }
    let revoked: usize = state
        .tasks
        .values()
        .map(|record| record.thread_pool.revoke(uid))
        .sum();
    let count = count - revoked;
    if count < limit {
        return Ok(());
    }
    Err(KernelOperationError::ProcessLimitExceeded {
        uid,
        count,
        limit: u64::try_from(limit).unwrap_or(u64::MAX),
    })
}

impl Kernel {
    /// Settle thread births before resolving a host-entry context. The
    /// empty-ledger path is one atomic load; membership readers use the
    /// same settlement body through the registry's settled view.
    pub fn settle_thread_ledger(&self) {
        let _ = self.registry().settled();
    }

    pub fn prepare_executable_thread_births(&self, context: &KernelContext) {
        if !context
            .thread()
            .control_lease()
            .lifecycle()
            .serves_threads()
        {
            return;
        }
        if context
            .task()
            .thread_adoption_factory()
            .is_none_or(|factory| !factory.executable_births())
        {
            return;
        }
        let state = self.registry().settled().read();
        let Some(record) = state
            .tasks
            .get(&context.task().key().id)
            .filter(|record| record.task.key() == context.task().key())
        else {
            return;
        };
        {
            let mut entries = record.thread_pool.entries.lock();
            entries.retain(|entry| {
                entry.adoption.is_some()
                    || carrick_core::lifecycle::revoke_unborn_control(
                        &*entry.page(),
                        entry.entry,
                        &*entry.control,
                    )
                    .is_err()
            });
        }
        // Only a newly installed executable factory can reopen post-exec custody.
        let _ = context
            .thread()
            .control_lease()
            .lifecycle()
            .reopen_after_exec_binding();
        // Binding a singleton process is not demand for sibling threads.
        // Its first actual host clone publishes the second live thread and
        // replenishes executable capacity before returning to the caller.
        // Fork/exec-only workloads therefore never reserve unused runtime
        // cells, while subsequent EL1 births keep the existing pool path.
        if context.thread().control_lease().lifecycle().live() == 1 {
            return;
        }
        self.registry()
            .thread_ledger()
            .replenish(self, &state, context);
    }

    /// A ring clone by the exact zone `member` found its process's standing
    /// pool empty and waits in carrier work for stock (#1974). That clone is
    /// the demand [`Self::prepare_executable_thread_births`] defers for a
    /// singleton, so stock the member's process as its first host clone
    /// would, through the same [`ThreadLedger::replenish`]. The answer is
    /// `Stocked` iff the member's page then holds claimable stock (stocked
    /// now, or already); stocking nothing (no standing depth, `RLIMIT_NPROC`,
    /// exhaustion, a closed gate, an unknown or stale member) is
    /// `Unstockable`, and the clone's rerun takes the host-issued answer.
    pub fn stock_thread_births_on_demand(
        &self,
        member: &carrick_sched_core::ThreadIdentity,
    ) -> carrick_core_abi::service::CarrierWorkReply {
        use carrick_core_abi::service::CarrierWorkReply;
        let Some(kernel) = self
            .registry()
            .thread_ledger()
            .kernel
            .get()
            .and_then(Weak::upgrade)
        else {
            return CarrierWorkReply::Unstockable;
        };
        let state = self.registry().settled().read();
        let Some((record, thread)) = state.tasks.values().find_map(|record| {
            record
                .task
                .threads()
                .into_iter()
                .find(|thread| {
                    let key = thread.key();
                    // The zone identity's own tid mapping (`El1TaskId`).
                    carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw() == member.tid
                        && key.serial.raw() == member.serial
                })
                .map(|thread| (record, thread))
        }) else {
            return CarrierWorkReply::Unstockable;
        };
        let page = thread.control_lease().lifecycle();
        if page.serves_threads()
            && record
                .task
                .thread_adoption_factory()
                .is_some_and(|factory| factory.executable_births())
        {
            let context = KernelContext::from_parts(
                kernel,
                record.task.clone(),
                thread.clone(),
                record.task.shared(),
                thread.resources(),
                record.revision,
            );
            self.registry()
                .thread_ledger()
                .replenish(self, &state, &context);
        }
        if carrick_core::lifecycle::stock::claimable(&*page) {
            CarrierWorkReply::Stocked
        } else {
            CarrierWorkReply::Unstockable
        }
    }

    /// Retire unused standing birth reservations after scheduler admission
    /// closes. The write view waits out replenishment that admitted a runtime
    /// submission before close but has not inserted its pool entry yet.
    /// Claimed/born entries fail the owner's revoke CAS and remain owned.
    pub(in crate::kernel) fn revoke_unused_thread_birth_capacity(&self) {
        let state = self.registry().settled().write();
        for record in state.tasks.values() {
            record.thread_pool.revoke_unused();
        }
    }

    /// Release inactive capacity only after every carrier executor has joined.
    /// # Safety
    /// No executor may access or resume any lifecycle record in this kernel.
    pub unsafe fn release_thread_birth_capacity_after_executors_stop(&self) {
        let state = self.registry().settled().read();
        for record in state.tasks.values() {
            let mut entries = record.thread_pool.entries.lock();
            for entry in entries.iter() {
                entry.page().close();
            }
            entries.clear();
            for published in record.thread_pool.published.lock().iter_mut() {
                published.control.lifecycle().close();
                drop(published.adoption.take());
            }
        }
    }

    pub fn adopt_born_thread_at_first_entry(
        self: &Arc<Self>,
        key: ThreadKey,
        frame: &carrick_el1_abi::ThreadCtx,
        before_publish: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<FirstEntryAdoption, String> {
        let Some(thread) = self.exact_thread_for_scheduler(key) else {
            return Ok(FirstEntryAdoption::NoHostThread);
        };
        if thread.execution_state().generation().is_some() {
            return Ok(FirstEntryAdoption::NotAdopted);
        }
        let task = thread.task().ok_or("born thread lost task")?;
        let context = self
            .context(task.key().id, key.tid)
            .map_err(|error| error.to_string())?;
        crate::schedule_point!(
            self.schedule_hooks(),
            super::schedule::Event::thread(&context, super::schedule::Point::BeforeFirstEntry)
        );
        if context.thread().key() != key {
            return Err("born first entry changed identity".into());
        }
        let Some(reservation) = self.take_thread_birth_adoption(task.key(), key) else {
            return Ok(FirstEntryAdoption::NotAdopted);
        };
        let factory = task
            .thread_adoption_factory()
            .ok_or("born thread lost adoption factory")?;
        factory.adopt_first_host_entry(&context, reservation, frame, before_publish)?;
        crate::schedule_point!(
            self.schedule_hooks(),
            super::schedule::Event::thread(&context, super::schedule::Point::FirstEntryFinished)
        );
        Ok(FirstEntryAdoption::Adopted)
    }

    /// Consume only the born thread's exact process-owned first-entry capacity.
    pub fn take_thread_birth_adoption(
        &self,
        task: super::objects::TaskKey,
        thread: super::objects::ThreadKey,
    ) -> Option<super::thread_adoption::ThreadBirthAdoptionReservation> {
        let state = self.registry().settled().read();
        let record = state
            .tasks
            .get(&task.id)
            .filter(|record| record.task.key() == task)?;
        record
            .task
            .thread(thread.tid)
            .filter(|live| live.key() == thread)?;
        record.thread_pool.take_adoption(thread)
    }

    /// Tids standing in `task`'s identity pool (diagnostics and tests).
    pub fn standing_thread_identities(&self, task: super::ids::TaskId) -> Vec<LinuxTid> {
        self.registry()
            .settled()
            .read()
            .tasks
            .get(&task)
            .map(|record| record.thread_pool.tids())
            .unwrap_or_default()
    }
}

/// What a host executor's first-entry adoption of an unadopted birth did.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirstEntryAdoption {
    /// The host thread now owns its first entry.
    Adopted,
    /// No host thread has this key. A host-owned birth always has one, so
    /// the caller treats this as a broken invariant, never as "not now"
    /// (#1100: a native fork child's birth reached here and was dropped).
    NoHostThread,
    /// The thread exists but its first entry was already issued or its
    /// adoption capacity is not this caller's.
    NotAdopted,
}

#[cfg(test)]
mod tests {
    use carrick_el1_abi::Lifecycle;
    use std::convert::Infallible;
    use std::sync::Arc;

    use crate::kernel::LinuxTid;
    use carrick_abi::{LinuxCloneFlags, LinuxResource, LinuxRlimit, NsGid, NsUid};
    use carrick_el1_abi::EntryState;
    use carrick_hal::ThreadId;

    use crate::kernel::clone_plan::ClonePlan;
    use crate::kernel::core::KernelContext;
    use crate::kernel::objects::LinuxWaitStatus;
    use crate::kernel::operations::KernelOperationError;
    use crate::kernel::operations::tests::bootstrap;

    const USER: NsUid = NsUid::new(1000);

    fn thread_plan() -> ClonePlan {
        ClonePlan::from_flags(
            LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
        )
        .expect("thread plan")
    }

    fn fork_plan() -> ClonePlan {
        ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan")
    }

    fn staged_abi_birth(
        kernel: &Arc<crate::kernel::Kernel>,
        caller: &KernelContext,
    ) -> (carrick_el1_abi::EntryRef, LinuxTid, impl FnOnce()) {
        let page = caller.thread().control_lease().lifecycle();
        let claim = page.claim_any().unwrap();
        let entry = claim.entry();
        let identity = page.identity(entry).unwrap();
        let control = {
            let state = kernel.registry().settled().read();
            state.tasks[&caller.task().key().id]
                .thread_pool
                .entries
                .lock()
                .iter()
                .find(|candidate| candidate.entry == entry)
                .unwrap()
                .control
                .clone()
        };
        let caller = caller.thread().key();
        let tid = LinuxTid::from_abi_positive(identity.tid as i32).unwrap();
        (entry, tid, move || {
            control
                .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
                .unwrap();
            page.thread_born().unwrap();
            page.record_born(
                claim,
                carrick_el1_abi::BornRecord {
                    caller_task: carrick_el1_abi::El1TaskId::from_linux_tid(caller.tid.raw()).raw(),
                    caller_serial: caller.serial.raw(),
                    clone_flags: (LinuxCloneFlags::THREAD
                        | LinuxCloneFlags::SIGHAND
                        | LinuxCloneFlags::VM
                        | LinuxCloneFlags::FS
                        | LinuxCloneFlags::FILES)
                        .bits(),
                    clear_child_tid: 0,
                    blocked: carrick_el1_abi::BlockedMask(0),
                },
            )
            .unwrap();
        })
    }

    #[derive(Clone, Copy)]
    enum ParentExitMembershipWindow {
        Birth,
        ZoneExit,
        HostExit,
        BirthAfterRetire,
        ReservedHeadroom,
    }

    /// Stage a ring-stocked birth on a `ring_stocked()` page using its own
    /// slot controls (`page.slot_controls()`), matching EL1's ring-owned
    /// thread stock without touching the host `thread_pool`.
    fn record_ring_abi_birth(
        page: &carrick_el1_abi::ThreadLifecyclePage,
        owner: &carrick_el1_abi::RingStockOwner<'_>,
        caller: &KernelContext,
        tid: u32,
    ) -> LinuxTid {
        let controls = page
            .slot_controls()
            .expect("host page is laid in a LifecycleSlot");
        let entry = page
            .stock_ring_entry(
                owner,
                0,
                carrick_el1_abi::EntryIdentity {
                    tid,
                    visible_tid: tid,
                    thread_serial: u64::from(tid),
                    birth: carrick_el1_abi::BirthSerial::of_task(caller.task().key().serial),
                    uid_credit: 0,
                },
                carrick_guest_arch::KernelVa::new(std::ptr::from_ref(&controls[1]) as u64),
            )
            .expect("ring stock publishes entry");
        let claim = page.claim_any().expect("claim ring-stocked entry");
        assert_eq!(claim.entry(), entry);
        controls[1]
            .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
            .unwrap();
        page.thread_born().unwrap();
        let caller_key = caller.thread().key();
        page.record_born(
            claim,
            carrick_el1_abi::BornRecord {
                caller_task: carrick_el1_abi::El1TaskId::from_linux_tid(caller_key.tid.raw()).raw(),
                caller_serial: caller_key.serial.raw(),
                clone_flags: (LinuxCloneFlags::THREAD
                    | LinuxCloneFlags::SIGHAND
                    | LinuxCloneFlags::VM
                    | LinuxCloneFlags::FS
                    | LinuxCloneFlags::FILES)
                    .bits(),
                clear_child_tid: 0,
                blocked: carrick_el1_abi::BlockedMask(0),
            },
        )
        .unwrap();
        LinuxTid::from_abi_positive(tid as i32).unwrap()
    }

    /// #4124 (P2 of #4114): the neutral owner, the lifecycle page, decides
    /// whether a host member's raw exit is the process's last. A ring birth
    /// on a ring-stocked page never folds into the host graph, yet it is a
    /// live member: the host leader's routed raw exit retires that thread
    /// only, leaving the process live for the ring member's own exit
    /// status. The host graph's thread count is not the authority.
    #[test]
    fn host_leader_exit_beside_a_ring_birth_is_nonfinal() {
        let (kernel, root) = bootstrap(9_870);
        let page = root.thread().control_lease().lifecycle();
        assert_eq!(
            page.live(),
            1,
            "only the leader is live before the ring birth"
        );
        // The ring's native stock owner admits the fresh page (#4114 option A)
        // and stocks its own entry: from here its births never announce to the
        // host ledger.
        // SAFETY: test exercises the ring-stocked branch of leader exit.
        let owner = page
            .begin_ring_stock_admission(unsafe {
                carrick_el1_abi::RingStockOwnerProof::new_for_installed_owner()
            })
            .expect("fresh root page has no committed owner")
            .expect("fresh root page admits ring stock")
            .commit();
        let tid = record_ring_abi_birth(&page, &owner, &root, 9_872);
        assert_eq!(page.live(), 2, "the ring birth is a live member");
        kernel.settle_thread_ledger();
        assert!(
            root.task().thread(tid).is_none(),
            "the host graph never folds a ring-stocked page's birth"
        );

        let retired = kernel.exit_thread(&root, None);
        assert!(
            retired.is_ok(),
            "the leader's exit beside a live ring member retires the thread, \
             not the process: {retired:?}"
        );
        assert!(
            !root.exact_thread_is_live(),
            "the leader's host thread retired"
        );
        assert!(
            kernel.task_is_live(root.task().key().id),
            "the process stays live for its ring member"
        );
        assert_eq!(page.live(), 1, "the ring member is the last live member");
    }

    /// #4125 (P3, `last_sibling_raw_exit`): a ring-owned member of the root
    /// is served under the process's host context, whose fd table is the host
    /// leader's. The leader's raw exit beside a live ring member retires the
    /// leader's thread, not the process's fd table: Linux keeps a thread
    /// group's table while any member lives. Red on #4118's head: the exit
    /// drained it, and the member's next `write(1)` aborted the soft A64 run
    /// (`captured operation reached a draining FileTable generation`). Once
    /// the page holds no member, the table retires as before.
    #[test]
    fn host_leader_exit_beside_a_ring_birth_keeps_the_process_fd_table() {
        let (kernel, root) = bootstrap(9_880);
        let page = root.thread().control_lease().lifecycle();
        // SAFETY: test exercises the ring-stocked branch of leader exit.
        let owner = page
            .begin_ring_stock_admission(unsafe {
                carrick_el1_abi::RingStockOwnerProof::new_for_installed_owner()
            })
            .expect("fresh root page has no committed owner")
            .expect("fresh root page admits ring stock")
            .commit();
        let _tid = record_ring_abi_birth(&page, &owner, &root, 9_882);
        assert_eq!(page.live(), 2, "the leader and its ring birth are live");
        let files = root.thread().resources().files();
        assert!(files.acquire_functional_lease().is_some());

        kernel.exit_thread(&root, None).unwrap();
        assert!(kernel.task_is_live(root.task().key().id));
        assert_eq!(page.live(), 1, "the ring member is the last live member");
        assert!(
            files.acquire_functional_lease().is_some(),
            "the ring member's host context keeps the process's fd table"
        );
        // The process's terminal retires it: the hold ends with the process.
        kernel.retire_file_table_for_exiting_task(&files, root.task().key());
        assert!(
            files.acquire_functional_lease().is_none(),
            "the process's terminal retires the table its ring members held"
        );
    }

    /// The hold is the ring members' only: a leader that retires beside a
    /// live **host** sibling on a page that is not ring-stocked leaves its
    /// own table unheld (this sibling was cloned without `CLONE_FILES`, so it
    /// holds a table of its own), and the table retires at the leader's exit
    /// as before.
    #[test]
    fn host_leader_exit_beside_a_host_sibling_retires_the_leaders_own_fd_table() {
        let (kernel, root) = bootstrap(9_885);
        let host_sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_886),
                None,
            )
            .unwrap();
        let page = root.thread().control_lease().lifecycle();
        assert!(!page.ring_stocked());
        let files = root.thread().resources().files();
        assert!(!Arc::ptr_eq(
            &files,
            &host_sibling.thread().resources().files()
        ));

        kernel.exit_thread(&root, None).unwrap();
        assert!(kernel.task_is_live(root.task().key().id));
        assert!(
            files.acquire_functional_lease().is_none(),
            "no member holds the leader's own table: it retires at its exit"
        );
        assert!(
            host_sibling
                .thread()
                .resources()
                .files()
                .acquire_functional_lease()
                .is_some(),
            "the sibling's own table is untouched"
        );
    }

    /// The refusal the page keeps: a host leader whose page holds no other
    /// live member is the process's last thread, and its routed exit is
    /// refused unchanged.
    #[test]
    fn host_leader_exit_with_no_other_live_member_is_the_last_thread() {
        let (kernel, root) = bootstrap(9_875);
        let host_sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_876),
                None,
            )
            .unwrap();
        kernel.exit_thread(&host_sibling, None).unwrap();
        let page = root.thread().control_lease().lifecycle();
        assert_eq!(page.live(), 1);
        assert!(matches!(
            kernel.exit_thread(&root, None),
            Err(KernelOperationError::LastThreadRequiresTaskExit(tid))
                if tid == root.thread().key().tid
        ));
        assert!(
            root.exact_thread_is_live(),
            "a refused exit retires nothing"
        );
        assert!(kernel.task_is_live(root.task().key().id));
        assert_eq!(page.live(), 1, "a refused exit leaves the page unchanged");
    }

    #[test]
    fn prepared_parent_exit_preserves_late_abi_birth_in_live_child() {
        parent_exit_membership_interleaving(ParentExitMembershipWindow::Birth);
    }

    #[test]
    fn prepared_parent_exit_preserves_late_zone_exit_in_live_child() {
        parent_exit_membership_interleaving(ParentExitMembershipWindow::ZoneExit);
    }

    #[test]
    fn prepared_parent_exit_preserves_late_host_exit_in_live_child() {
        parent_exit_membership_interleaving(ParentExitMembershipWindow::HostExit);
    }

    #[test]
    fn prepared_parent_exit_preserves_membership_until_completion_publication() {
        parent_exit_membership_interleaving(ParentExitMembershipWindow::BirthAfterRetire);
    }

    #[test]
    fn prepared_parent_exit_keeps_revision_headroom_across_child_membership() {
        parent_exit_membership_interleaving(ParentExitMembershipWindow::ReservedHeadroom);
    }

    fn parent_exit_membership_interleaving(window: ParentExitMembershipWindow) {
        let (kernel, root) = bootstrap(9_850);
        let parent = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_851),
                "exiting parent".into(),
                None,
            )
            .unwrap();
        let child = kernel
            .fork_task(
                &parent,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_852),
                "live exit participant".into(),
                None,
            )
            .unwrap();
        let sibling = kernel
            .clone_thread(
                &child,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_853),
                None,
            )
            .unwrap();
        let page = child.thread().control_lease().lifecycle();
        let (entry, tid, record_birth) = staged_abi_birth(&kernel, &sibling);
        let mut record_birth = Some(record_birth);
        let is_exit = matches!(
            window,
            ParentExitMembershipWindow::ZoneExit | ParentExitMembershipWindow::HostExit
        );
        let born = if is_exit {
            record_birth.take().unwrap()();
            Some(kernel.context(child.task().key().id, tid).unwrap())
        } else {
            None
        };
        let zone_exit = matches!(window, ParentExitMembershipWindow::ZoneExit)
            .then(|| page.begin_exit(entry).unwrap());

        // The exiting parent reserves its live child's parent edge, while a
        // sibling has already admitted a clone or nonfinal exit at EL1.
        let prepared = kernel
            .prepare_task_exit_key(
                parent.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap();
        assert!(matches!(
            kernel.prepare_task_exit_key(child.task().key(), LinuxWaitStatus::from_wait_encoding(0), None),
            Err(KernelOperationError::TaskBusy(id)) if id == child.task().key().id
        ));
        assert!(matches!(
            kernel.create_process_group(child.task().key().id, None),
            Err(KernelOperationError::TaskBusy(id)) if id == child.task().key().id
        ));
        if matches!(window, ParentExitMembershipWindow::ReservedHeadroom) {
            let current = kernel
                .context(child.task().key().id, child.thread().key().tid)
                .unwrap();
            child
                .task()
                .exhaust_unreserved_revisions_for_test(current.revision());
            assert!(child.task().next_revision(current.revision()).is_none());
        }
        let mut prepared = Some(prepared);
        let retired = if matches!(window, ParentExitMembershipWindow::BirthAfterRetire) {
            Some(prepared.take().unwrap().retire_notifying(|_| {}).unwrap())
        } else {
            None
        };
        // No gate closes the live participant's unrelated thread activity.
        assert_eq!(page.gate(), carrick_el1_abi::GateState::Open);
        assert!(sibling.exact_thread_is_live());
        if let Some(record_birth) = record_birth.take() {
            record_birth();
        } else if let Some(zone_exit) = zone_exit {
            page.try_exit().unwrap();
            zone_exit.commit().unwrap();
        } else {
            kernel.exit_thread(born.as_ref().unwrap(), None).unwrap();
        }
        // A membership observer forces real ABI settlement while the parent
        // edge is still reserved, independently of terminal settlement itself.
        kernel.settle_thread_ledger();
        let zombie = if let Some(retired) = retired {
            retired.publish().expect("publish retired parent exit")
        } else {
            prepared
                .take()
                .unwrap()
                .commit()
                .expect("child membership must not invalidate prepared parent exit")
        };
        assert_eq!(zombie.key, parent.task().key());
        assert_eq!(child.task().parent(), Some(root.task().key()));
        assert!(root.exact_thread_is_live());
        assert!(sibling.exact_thread_is_live());
        if is_exit {
            assert!(kernel.context(child.task().key().id, tid).is_err());
            assert_eq!(page.live(), 2);
            assert_eq!(
                page.state(entry.index()),
                Some((entry.generation(), EntryState::Reaped))
            );
        } else {
            let born = kernel.context(child.task().key().id, tid).unwrap();
            assert_eq!(born.thread().key().tid, tid);
            assert_eq!(page.live(), 3);
            assert_eq!(
                page.state(entry.index()),
                Some((entry.generation(), EntryState::Published))
            );
            if matches!(window, ParentExitMembershipWindow::ReservedHeadroom) {
                assert!(child.task().next_revision(born.revision()).is_none());
                kernel
                    .exit_thread(&born, None)
                    .expect("reserved retirement survives topology publication");
            }
        }
        assert_eq!(kernel.validate_invariants(), Ok(()));
    }

    #[test]
    fn prepared_parent_exit_rejects_unowned_participant_revision_change() {
        let (kernel, root) = bootstrap(9_860);
        let child = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_861),
                "reserved child".into(),
                None,
            )
            .unwrap();
        let prepared = kernel
            .prepare_task_exit_key(
                root.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap();
        {
            let mut state = kernel.registry().settled().write();
            let record = state.tasks.get_mut(&child.task().key().id).unwrap();
            record.revision = record.revision.next().unwrap();
        }
        assert!(
            matches!(prepared.commit(), Err(KernelOperationError::ExitTopologyChanged(id)) if id == child.task().key().id)
        );
        assert_eq!(child.task().parent(), Some(root.task().key()));
        assert!(root.exact_thread_is_live());
        assert_eq!(kernel.validate_invariants(), Ok(()));
    }

    #[test]
    fn prepared_parent_exit_drop_releases_participant_revision_credit() {
        let (kernel, root) = bootstrap(9_870);
        let child = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_871),
                "reserved child".into(),
                None,
            )
            .unwrap();
        let prepared = kernel
            .prepare_task_exit_key(
                root.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap();
        child
            .task()
            .exhaust_unreserved_revisions_for_test(child.revision());
        assert!(child.task().next_revision(child.revision()).is_none());
        drop(prepared);
        assert!(child.task().next_revision(child.revision()).is_some());
        assert_eq!(child.task().parent(), Some(root.task().key()));
        assert_eq!(kernel.validate_invariants(), Ok(()));
    }

    #[test]
    fn prepared_task_exit_preserves_its_late_abi_birth() {
        prepared_task_exit_membership_interleaving(false);
    }

    #[test]
    fn prepared_task_exit_preserves_its_late_zone_exit() {
        prepared_task_exit_membership_interleaving(true);
    }

    fn prepared_task_exit_membership_interleaving(zone_exit: bool) {
        let (kernel, root) = bootstrap(1);
        let exiting = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_881),
                "terminal task2".into(),
                None,
            )
            .unwrap();
        assert_eq!(exiting.task().key().id.raw(), 2);
        let sibling = kernel
            .clone_thread(
                &exiting,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_882),
                None,
            )
            .unwrap();
        let (entry, tid, record_birth) = staged_abi_birth(&kernel, &sibling);
        let mut record_birth = Some(record_birth);
        let page = exiting.thread().control_lease().lifecycle();
        let zone_exit = if zone_exit {
            record_birth.take().unwrap()();
            kernel.settle_thread_ledger();
            Some(page.begin_exit(entry).unwrap())
        } else {
            None
        };
        let prepared = kernel
            .prepare_task_exit_key(
                exiting.task().key(),
                LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap();
        // Terminal close prevents new EL1 claims, but an admitted transition
        // can still finish and must be settled before graph retirement.
        page.close();
        if let Some(record_birth) = record_birth {
            record_birth();
        } else {
            page.try_exit().unwrap();
            zone_exit.unwrap().commit().unwrap();
        }
        let zombie = prepared
            .commit()
            .expect("task2 membership changed after exit preparation");
        assert_eq!(zombie.key, exiting.task().key());
        assert!(kernel.context(exiting.task().key().id, tid).is_err());
        assert!(root.exact_thread_is_live());
        assert_eq!(kernel.validate_invariants(), Ok(()));
    }

    #[test]
    fn lifecycle_fork_admission_declines_in_flight_birth_in_only_its_owner() {
        birth_conflict_scope("fork");
    }
    #[test]
    fn lifecycle_ptrace_admission_declines_in_flight_birth_in_only_its_owner() {
        birth_conflict_scope("ptrace");
    }
    #[test]
    fn lifecycle_seccomp_admission_declines_in_flight_birth_in_only_its_owner() {
        birth_conflict_scope("seccomp");
    }
    fn birth_conflict_scope(operation: &str) {
        let (kernel, root) = bootstrap(9_810);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_811),
                "scope-peer".into(),
                None,
            )
            .unwrap();
        kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_812),
                None,
            )
            .unwrap();
        kernel
            .clone_thread(
                &peer,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_813),
                None,
            )
            .unwrap();
        let page = peer.thread().control_lease().lifecycle();
        let root_page = root.thread().control_lease().lifecycle();
        let claim = page.claim_any().unwrap();
        let current = kernel
            .context(peer.task().key().id, peer.thread().key().tid)
            .unwrap();
        match operation {
            "fork" => assert!(matches!(
                kernel.reserve_fork(&current, fork_plan(), "conflict".into(), None),
                Err(KernelOperationError::LifecycleAdmissionBusy(_))
            )),
            "ptrace" => assert!(!kernel.claim_ptrace_traceme(&current)),
            "seccomp" => assert!(matches!(
                kernel.with_seccomp_admission::<(), ()>(&current, || panic!(
                    "filter must not install while birth is claimed"
                )),
                Err(KernelOperationError::LifecycleAdmissionBusy(_))
            )),
            _ => unreachable!(),
        }
        let other_claim = root_page.claim_any().unwrap();
        root_page.unclaim(other_claim).unwrap();
        page.unclaim(claim).unwrap();
        match operation {
            "fork" => {
                let reserved = kernel
                    .reserve_fork(&current, fork_plan(), "allowed".into(), None)
                    .unwrap();
                assert_eq!(page.gate(), carrick_el1_abi::GateState::ForkClosing);
                assert_eq!(root_page.gate(), carrick_el1_abi::GateState::Open);
                #[derive(Debug)]
                struct ExecutableFactory(super::super::TaskKey);
                impl super::super::thread_adoption::ThreadBirthAdoptionFactory for ExecutableFactory {
                    fn executable_births(&self) -> bool {
                        true
                    }
                    fn owner(&self) -> super::super::TaskKey {
                        self.0
                    }
                    fn reserve(
                        &self,
                        _: super::super::ThreadKey,
                    ) -> Option<super::super::thread_adoption::ThreadBirthAdoptionReservation>
                    {
                        None
                    }
                }
                current
                    .task()
                    .install_thread_adoption_factory(Arc::new(ExecutableFactory(
                        current.task().key(),
                    )))
                    .unwrap();
                kernel.prepare_executable_thread_births(&current);
                assert_eq!(
                    page.gate(),
                    carrick_el1_abi::GateState::ForkClosing,
                    "factory installation cannot release another operation's admission custody"
                );
                drop(reserved);
                assert_eq!(page.gate(), carrick_el1_abi::GateState::Open);
            }
            "ptrace" => {
                assert!(kernel.claim_ptrace_traceme(&current));
                assert_eq!(page.gate(), carrick_el1_abi::GateState::HostOnly);
            }
            "seccomp" => {
                assert!(
                    kernel
                        .with_seccomp_admission(&current, || Err::<(), ()>(()))
                        .unwrap()
                        .is_err()
                );
                assert_eq!(page.gate(), carrick_el1_abi::GateState::Open);
                assert!(
                    kernel
                        .with_seccomp_admission(&current, || {
                            assert_eq!(page.gate(), carrick_el1_abi::GateState::ForkClosing);
                            assert_eq!(root_page.gate(), carrick_el1_abi::GateState::Open);
                            Ok::<(), ()>(())
                        })
                        .unwrap()
                        .is_ok()
                );
                assert_eq!(page.gate(), carrick_el1_abi::GateState::HostOnly);
                assert!(page.claim_any().is_err());
                let filtered = kernel
                    .context(current.task().key().id, current.thread().key().tid)
                    .unwrap();
                let child = kernel
                    .fork_task(
                        &filtered,
                        fork_plan(),
                        ThreadId::synthetic_for_tests(9_814),
                        "filtered-child".into(),
                        None,
                    )
                    .unwrap();
                assert_eq!(
                    child.thread().control_lease().lifecycle().gate(),
                    carrick_el1_abi::GateState::HostOnly,
                    "a fork must not reopen inherited filter authority"
                );
            }
            _ => unreachable!(),
        }
        assert_eq!(root_page.gate(), carrick_el1_abi::GateState::Open);
    }

    #[test]
    fn credential_update_preserves_claimed_sibling_birth_and_uid_accounting() {
        credential_birth_interleaving(false);
    }

    #[test]
    fn credential_update_settles_own_completed_birth_before_cow() {
        credential_birth_interleaving(true);
    }

    fn credential_birth_interleaving(own_completed_birth: bool) {
        let (kernel, root) = bootstrap(9_830);
        kernel.registry().thread_ledger().set_pool_depth_for_test(4);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_831),
                "credential-peer".into(),
                None,
            )
            .unwrap();
        let peer = unprivileged(&kernel, &peer, 32);
        let sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_832),
                None,
            )
            .unwrap();
        let sibling = unprivileged(&kernel, &sibling, 32);
        // Prime standing credits from B's uid, then retire the priming thread.
        let priming = kernel
            .clone_thread(
                &sibling,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_833),
                None,
            )
            .unwrap();
        kernel.exit_thread(&priming, None).unwrap();
        let page = root.thread().control_lease().lifecycle();
        let claim = page.claim_any().unwrap();
        let entry = claim.entry();
        let identity = page.identity(entry).unwrap();
        let control = {
            let state = kernel.registry().settled().read();
            let record = state.tasks.get(&root.task().key().id).unwrap();
            let entries = record.thread_pool.entries.lock();
            let pooled = entries
                .iter()
                .find(|candidate| candidate.entry == entry)
                .unwrap();
            assert_eq!(pooled.credit, USER);
            pooled.control.clone()
        };
        let mut record_birth = Some(|| {
            control
                .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
                .unwrap();
            page.thread_born().unwrap();
            page.record_born(
                claim,
                carrick_el1_abi::BornRecord {
                    caller_task: carrick_el1_abi::El1TaskId::from_linux_tid(
                        sibling.thread().key().tid.raw(),
                    )
                    .raw(),
                    caller_serial: sibling.thread().key().serial.raw(),
                    clone_flags: (LinuxCloneFlags::THREAD
                        | LinuxCloneFlags::SIGHAND
                        | LinuxCloneFlags::VM
                        | LinuxCloneFlags::FS
                        | LinuxCloneFlags::FILES)
                        .bits(),
                    clear_child_tid: 0,
                    blocked: carrick_el1_abi::BlockedMask(0),
                },
            )
            .unwrap();
        });
        if own_completed_birth {
            // A thread cannot execute clone and set*id simultaneously. Its
            // completed Born must settle with the pre-change credentials.
            record_birth.take().unwrap()();
        }
        // Avoid a context lookup after Born above: update_credentials itself
        // must settle the completed birth before changing its caller.
        let current = if own_completed_birth {
            sibling.retain_exact()
        } else {
            kernel
                .context(root.task().key().id, root.thread().key().tid)
                .unwrap()
        };
        let changed = kernel
            .update_credentials(&current, |credentials| {
                credentials.seed_identity(NsUid::new(3000), NsGid::new(3000));
            })
            .unwrap();
        assert_eq!(changed.resources().credentials().ruid(), NsUid::new(3000));
        if !own_completed_birth {
            assert_eq!(page.claimed_count(), 1);
            assert_eq!(page.identity(entry).unwrap(), identity);
            let state = kernel.registry().settled().read();
            assert_eq!(
                state
                    .tasks
                    .get(&root.task().key().id)
                    .unwrap()
                    .thread_pool
                    .credits(Some(USER)),
                1,
                "only the claimed uid credit survives unused-credit revocation"
            );
            drop(state);
            record_birth.take().unwrap()();
        }
        let tid = LinuxTid::from_abi_positive(identity.tid as i32).unwrap();
        let child = kernel.context(root.task().key().id, tid).unwrap();
        assert_eq!(
            child.resources().credentials().ruid(),
            USER,
            "clone inherits B's credentials, not A's new credentials"
        );
        assert_eq!(child.resources().credentials().rgid(), NsGid::new(1000));
        assert_eq!(
            page.state(entry.index()),
            Some((entry.generation(), EntryState::Published))
        );
        assert_eq!(kernel.registry().thread_ledger().in_flight_threads(USER), 0);
        assert!(peer.exact_thread_is_live());
        let expected_count = if own_completed_birth { 2 } else { 3 };
        peer.task()
            .replace_rlimit(LinuxResource::Nproc, |_| {
                Ok::<_, Infallible>(LinuxRlimit::new(expected_count as u64, 8192))
            })
            .unwrap();
        let peer = kernel
            .context(peer.task().key().id, peer.thread().key().tid)
            .unwrap();
        assert!(
            matches!(kernel.reserve_thread_clone(&peer, thread_plan(), None),
            Err(KernelOperationError::ProcessLimitExceeded { uid: USER, count, .. }) if count == expected_count)
        );
        kernel.exit_thread(&child, None).unwrap();
        let admitted = kernel
            .reserve_thread_clone(&peer, thread_plan(), None)
            .unwrap();
        drop(admitted);
        assert_eq!(kernel.registry().thread_ledger().in_flight_threads(USER), 0);
    }

    #[test]
    fn lifecycle_reservation_release_precedes_credential_wake_in_two_processes() {
        let (kernel, root) = bootstrap(9_820);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_821),
                "release-peer".into(),
                None,
            )
            .unwrap();
        let reservation = kernel
            .reserve_fork(&root, fork_plan(), "release-owner".into(), None)
            .unwrap();
        let exact = root.retain_exact();
        let updating = kernel.clone();
        let peer_page = peer.thread().control_lease().lifecycle().clone();
        let (sent, received) = std::sync::mpsc::channel();
        let _subscription = kernel.subscribe_reservation_change(
            kernel.reservation_epoch(),
            Arc::new(move || {
                let result = updating.update_credentials(&exact, |_| {}).map(|_| ());
                sent.send((result, peer_page.gate())).unwrap();
            }),
        );
        drop(reservation);
        let (result, peer_gate) = received
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        assert!(
            result.is_ok(),
            "reservation wake must already own released birth admission: {result:?}"
        );
        assert_eq!(peer_gate, carrick_el1_abi::GateState::Open);
    }

    #[test]
    fn lifecycle_exec_admission_retires_only_its_process_birth_capacity() {
        let (kernel, root) = bootstrap(9_798);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_799),
                "exec-peer".into(),
                None,
            )
            .unwrap();
        kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_800),
                None,
            )
            .unwrap();
        kernel
            .clone_thread(
                &peer,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_801),
                None,
            )
            .unwrap();
        let page = root.thread().control_lease().lifecycle();
        let peer_page = peer.thread().control_lease().lifecycle();
        let claim = page.claim_any().unwrap();
        let current = kernel
            .context(root.task().key().id, root.thread().key().tid)
            .unwrap();
        assert!(
            matches!(
                kernel.prepare_exec(&current, None),
                Err(crate::kernel::ExecError::TaskBusy)
            ),
            "exec must not take MM authority from an in-flight ABI birth"
        );
        let peer_claim = peer_page.claim_any().unwrap();
        peer_page.unclaim(peer_claim).unwrap();
        page.unclaim(claim).unwrap();
        let prepared = kernel.prepare_exec(&current, None).unwrap();
        assert_eq!(page.gate(), carrick_el1_abi::GateState::ForkClosing);
        assert!(page.claim_any().is_err());
        let peer_claim = peer_page.claim_any().unwrap();
        peer_page.unclaim(peer_claim).unwrap();
        let committed = kernel.commit_exec(prepared, None).unwrap();
        assert_ne!(committed.shared().mm().id(), current.shared().mm().id());
        assert_eq!(page.gate(), carrick_el1_abi::GateState::AwaitingExecBinding);
        let post_exec_fork = kernel
            .reserve_fork(&committed, fork_plan(), "post-exec".into(), None)
            .unwrap();
        assert_eq!(page.gate(), carrick_el1_abi::GateState::ForkClosing);
        drop(post_exec_fork);
        assert_eq!(page.gate(), carrick_el1_abi::GateState::AwaitingExecBinding);
        assert_eq!(
            page.claim_any(),
            Err(carrick_el1_abi::TransitionError::PoolEmpty),
            "old executable capacity must be revoked before MM replacement"
        );
        assert_eq!(peer_page.gate(), carrick_el1_abi::GateState::Open);
    }

    /// #1974: binding a singleton is not demand, but its ring clone that
    /// found the pool empty is. On-demand stock fills exactly the demanding
    /// member's process; an unknown or stale member and a zero standing depth
    /// stock nothing, so that clone's rerun takes the host answer.
    #[test]
    fn on_demand_stock_fills_only_the_demanding_process() {
        use crate::kernel::thread_adoption::{
            ThreadBirthAdoptionFactory, ThreadBirthAdoptionReservation,
        };
        #[derive(Debug)]
        struct Executable(crate::kernel::TaskKey);
        impl ThreadBirthAdoptionFactory for Executable {
            fn executable_births(&self) -> bool {
                true
            }
            fn owner(&self) -> crate::kernel::TaskKey {
                self.0
            }
            fn reserve(
                &self,
                thread: crate::kernel::ThreadKey,
            ) -> Option<ThreadBirthAdoptionReservation> {
                Some(ThreadBirthAdoptionReservation::new(self.0, thread, ()))
            }
        }
        let member =
            |context: &KernelContext, serial_delta: u64| carrick_sched_core::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(context.thread().key().tid.raw())
                    .raw(),
                serial: context.thread().key().serial.raw() + serial_delta,
                ..Default::default()
            };
        let (kernel, root) = bootstrap(9_850);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_851),
                "stock-peer".into(),
                None,
            )
            .unwrap();
        for context in [&root, &peer] {
            context
                .task()
                .install_thread_adoption_factory(Arc::new(Executable(context.task().key())))
                .unwrap();
            kernel.prepare_executable_thread_births(context);
        }
        let standing = |context: &KernelContext| {
            kernel
                .standing_thread_identities(context.task().key().id)
                .len()
        };
        assert_eq!((standing(&root), standing(&peer)), (0, 0), "singletons");
        use carrick_core_abi::service::CarrierWorkReply;
        assert_eq!(
            kernel.stock_thread_births_on_demand(&member(&root, 1)),
            CarrierWorkReply::Unstockable
        );
        assert_eq!((standing(&root), standing(&peer)), (0, 0), "stale member");
        assert_eq!(
            kernel.stock_thread_births_on_demand(&member(&root, 0)),
            CarrierWorkReply::Stocked
        );
        assert_eq!(
            (standing(&root), standing(&peer)),
            (super::DEFAULT_THREAD_POOL_DEPTH, 0),
            "exactly the demanding process"
        );
        let page = root.thread().control_lease().lifecycle();
        let mut claims = Vec::new();
        for _ in 0..page.entry_count() {
            if !carrick_core::lifecycle::stock::claimable(&*page) {
                assert_eq!(
                    kernel.stock_thread_births_on_demand(&member(&root, 0)),
                    CarrierWorkReply::Stocked
                );
            }
            claims.push(
                page.claim_any()
                    .expect("the rerun claims the stocked entry"),
            );
        }
        let (before, _before_reservation) = kernel.ids().reserve_thread().unwrap();
        assert_eq!(
            kernel.stock_thread_births_on_demand(&member(&root, 0)),
            CarrierWorkReply::Unstockable
        );
        let (after, _after_reservation) = kernel.ids().reserve_thread().unwrap();
        assert_eq!(
            after.raw(),
            before.raw() + 1,
            "full stock must not spend a TID"
        );
        for claim in claims {
            page.unclaim(claim).unwrap();
        }
        kernel.registry().thread_ledger().set_pool_depth_for_test(0);
        assert_eq!(
            kernel.stock_thread_births_on_demand(&member(&peer, 0)),
            CarrierWorkReply::Unstockable
        );
        assert_eq!(standing(&peer), 0, "no standing depth, no stock");
    }

    /// #4114: a page the ring's native stock owner admitted is that owner's
    /// alone. Neither a ring clone's on-demand stock request nor a binding
    /// that would replenish a multithreaded process stocks it here, so the
    /// stock never has a second owner or a second growth path.
    #[test]
    fn ring_stocked_page_is_never_host_stocked() {
        use crate::kernel::thread_adoption::{
            ThreadBirthAdoptionFactory, ThreadBirthAdoptionReservation,
        };
        use carrick_core_abi::service::CarrierWorkReply;
        #[derive(Debug)]
        struct Executable(crate::kernel::TaskKey);
        impl ThreadBirthAdoptionFactory for Executable {
            fn executable_births(&self) -> bool {
                true
            }
            fn owner(&self) -> crate::kernel::TaskKey {
                self.0
            }
            fn reserve(
                &self,
                thread: crate::kernel::ThreadKey,
            ) -> Option<ThreadBirthAdoptionReservation> {
                Some(ThreadBirthAdoptionReservation::new(self.0, thread, ()))
            }
        }
        let (kernel, root) = bootstrap(9_870);
        root.task()
            .install_thread_adoption_factory(Arc::new(Executable(root.task().key())))
            .unwrap();
        kernel.prepare_executable_thread_births(&root);
        let page = root.thread().control_lease().lifecycle();
        assert!(
            page.slot_controls().is_some(),
            "every host page is laid in the slot shape the ring admits"
        );
        // SAFETY: test exercises the ring-stocked exclusion on ThreadLedger::replenish.
        let _owner = page
            .begin_ring_stock_admission(unsafe {
                carrick_el1_abi::RingStockOwnerProof::new_for_installed_owner()
            })
            .expect("fresh root page has no committed owner")
            .expect("fresh root page admits ring stock")
            .commit();
        let member = carrick_sched_core::ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(root.thread().key().tid.raw()).raw(),
            serial: root.thread().key().serial.raw(),
            ..Default::default()
        };
        assert_eq!(
            kernel.stock_thread_births_on_demand(&member),
            CarrierWorkReply::Unstockable
        );
        // A host clone publishes a second live thread (and replenishes after
        // its publication); a binding of a multithreaded process replenishes.
        let _sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_871),
                None,
            )
            .unwrap();
        kernel.settle_thread_ledger();
        assert_eq!(page.live(), 2);
        kernel.prepare_executable_thread_births(&root);
        assert_eq!(
            kernel
                .standing_thread_identities(root.task().key().id)
                .len(),
            0,
            "the host ledger stocked a ring-stocked page"
        );
        assert_eq!(
            page.claim_any().map(|_| ()),
            Err(carrick_el1_abi::TransitionError::PoolEmpty)
        );
    }

    /// #4118 P0 #2: an in-flight `RingStockClaim` excludes host replenishment
    /// without publishing `ring_stocked`; rolling back the claim on failure
    /// restores the page byte-identically so host replenishment succeeds, and
    /// a subsequent ring claim against the host-stocked page refuses with
    /// `HostStocked` leaving both the page and the host ledger unchanged.
    #[test]
    fn failed_ring_stock_claim_rolls_back_and_host_stocked_refusal_preserves_ledger() {
        let (kernel, root) = bootstrap(9_890);
        let page = root.thread().control_lease().lifecycle();

        // 1. Hold an uncommitted ring-stock claim (simulating admission in
        //    flight before `new_with_wait` finishes): host replenish must not
        //    stock the page, and `ring_stocked()` must remain false.
        // SAFETY: test exercises rollback of an uncommitted ring stock claim.
        let claim = page
            .begin_ring_stock_admission(unsafe {
                carrick_el1_abi::RingStockOwnerProof::new_for_installed_owner()
            })
            .expect("fresh root page has no committed owner")
            .expect("fresh root page admits ring claim");
        assert!(!page.ring_stocked());
        assert!(!page.allows_host_stock());
        let first_sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_891),
                None,
            )
            .unwrap();
        assert_eq!(
            kernel
                .standing_thread_identities(root.task().key().id)
                .len(),
            0,
            "host replenish must not stock while ring admission is in flight"
        );
        assert_eq!(
            page.claim_any().map(|_| ()),
            Err(carrick_el1_abi::TransitionError::PoolEmpty)
        );
        assert!(!page.host_stocked());

        // 2. Roll back the uncommitted claim (admission failed with Busy/Invalid):
        //    `allows_host_stock` is restored and host replenish stocks cleanly.
        drop(claim);
        assert!(!page.ring_stocked());
        assert!(page.allows_host_stock());
        kernel.exit_thread(&first_sibling, None).unwrap();
        let second_sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_892),
                None,
            )
            .unwrap();
        let standing_before = kernel.standing_thread_identities(root.task().key().id);
        assert!(
            !standing_before.is_empty(),
            "host ledger must stock after a failed ring admission rolled back"
        );
        assert!(page.host_stocked());
        assert!(!page.ring_stocked());

        // 3. A subsequent ring admission against the host-stocked page refuses
        //    atomically with HostStocked, leaving page and ledger unchanged.
        let states_before: Vec<_> = (0..carrick_el1_abi::THREAD_POOL_ENTRIES)
            .map(|i| page.state(i))
            .collect();
        // SAFETY: test exercises negative HostStocked refusal.
        let refused = page.begin_ring_stock_admission(unsafe {
            carrick_el1_abi::RingStockOwnerProof::new_for_installed_owner()
        });
        assert_eq!(
            refused.unwrap_err(),
            carrick_el1_abi::RingStockRefusal::HostStocked
        );
        assert!(!page.ring_stocked());
        assert!(page.host_stocked());
        assert_eq!(
            kernel.standing_thread_identities(root.task().key().id),
            standing_before,
            "refused ring admission must leave host ledger standing identities unchanged"
        );
        let states_after: Vec<_> = (0..carrick_el1_abi::THREAD_POOL_ENTRIES)
            .map(|i| page.state(i))
            .collect();
        assert_eq!(
            states_after, states_before,
            "refused ring admission must leave lifecycle page entries byte-identical"
        );
        kernel.exit_thread(&second_sibling, None).unwrap();
    }

    #[test]
    fn lifecycle_adoption_capacity_declines_before_birth_in_only_its_owner() {
        use crate::kernel::thread_adoption::{
            ThreadBirthAdoptionFactory, ThreadBirthAdoptionReservation,
        };
        #[derive(Debug)]
        struct Factory {
            owner: crate::kernel::TaskKey,
            decline: bool,
        }
        impl ThreadBirthAdoptionFactory for Factory {
            fn owner(&self) -> crate::kernel::TaskKey {
                self.owner
            }
            fn reserve(
                &self,
                thread: crate::kernel::ThreadKey,
            ) -> Option<ThreadBirthAdoptionReservation> {
                (!self.decline).then(|| ThreadBirthAdoptionReservation::new(self.owner, thread, ()))
            }
        }
        let (kernel, root) = bootstrap(9_696);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_697),
                "adoption-peer".into(),
                None,
            )
            .unwrap();
        root.task()
            .install_thread_adoption_factory(Arc::new(Factory {
                owner: root.task().key(),
                decline: true,
            }))
            .unwrap();
        let peer_factory = Arc::new(Factory {
            owner: peer.task().key(),
            decline: false,
        });
        assert!(
            root.task()
                .install_thread_adoption_factory(peer_factory.clone())
                .is_err()
        );
        peer.task()
            .install_thread_adoption_factory(peer_factory)
            .unwrap();
        let before = kernel.ids().counts();
        let state = kernel.registry().settled().read();
        let pool = &state.tasks.get(&root.task().key().id).unwrap().thread_pool;
        assert!(
            !pool.push(&kernel, &state, root.task(), NsUid::ROOT),
            "failed adoption capacity must leave the guest clone on its host fallback"
        );
        assert_eq!(kernel.ids().counts(), before);
        assert_eq!(
            root.thread().control_lease().lifecycle().claim_any(),
            Err(carrick_el1_abi::TransitionError::PoolEmpty)
        );
        let pool = &state.tasks.get(&peer.task().key().id).unwrap().thread_pool;
        assert!(pool.push(&kernel, &state, peer.task(), NsUid::ROOT));
        assert!(peer.exact_thread_is_live());
    }

    #[test]
    fn lifecycle_resource_failure_leaves_no_claimable_birth_or_identity() {
        let (kernel, root) = bootstrap(9_694);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_695),
                "resource-peer".into(),
                None,
            )
            .unwrap();
        let before = kernel.ids().counts();
        kernel.object_ids().exhaust_for_test();
        let state = kernel.registry().settled().read();
        let pool = &state.tasks.get(&root.task().key().id).unwrap().thread_pool;
        assert!(!pool.push(&kernel, &state, root.task(), NsUid::ROOT));
        assert_eq!(
            root.thread().control_lease().lifecycle().claim_any(),
            Err(carrick_el1_abi::TransitionError::PoolEmpty)
        );
        assert_eq!(kernel.ids().counts(), before);
        assert!(peer.exact_thread_is_live());
        assert_eq!(peer.thread().control_lease().lifecycle().live(), 1);
    }

    #[test]
    fn lifecycle_host_membership_updates_only_its_process_live_count() {
        let (kernel, root) = bootstrap(9_690);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_691),
                "count-peer".into(),
                None,
            )
            .unwrap();
        let root_control = root.thread().control_lease();
        let peer_control = peer.thread().control_lease();
        let page = root_control.lifecycle();
        let child = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_692),
                None,
            )
            .unwrap();
        assert_eq!(page.live(), 2, "host birth absent from EL1 live authority");
        assert_eq!(peer_control.lifecycle().live(), 1);
        kernel.exit_thread(&child, None).unwrap();
        assert_eq!(page.live(), 1, "host retirement left an EL1 phantom");
        assert_eq!(peer_control.lifecycle().live(), 1);
    }

    #[test]
    fn lifecycle_host_and_guest_claims_share_identity_authority_in_two_processes() {
        let (kernel, root) = bootstrap(9_660);
        kernel.registry().thread_ledger().set_pool_depth_for_test(4);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_661),
                "pool-peer".into(),
                None,
            )
            .unwrap();
        for (index, parent) in [&root, &peer].into_iter().enumerate() {
            let sibling = kernel
                .clone_thread(
                    parent,
                    thread_plan(),
                    ThreadId::synthetic_for_tests(9_662 + index as i32),
                    None,
                )
                .unwrap();
            let standing = kernel.standing_thread_identities(parent.task().key().id);
            assert_eq!(standing.len(), 4);
            let page = parent.thread().control_lease().lifecycle();
            let guest = page
                .claim_any()
                .expect("kernel standing identities must be guest-claimable");
            let identity = page.identity(guest.entry()).unwrap();
            assert_eq!(identity.tid as i32, standing[0].raw());
            let host = kernel
                .reserve_thread_clone(parent, thread_plan(), None)
                .unwrap();
            assert_ne!(
                host.tid().raw(),
                identity.tid as i32,
                "host reissued a guest-claimed identity"
            );
            page.unclaim(guest).unwrap();
            drop((host, sibling));
        }
    }

    #[test]
    fn clone_refusal_producer_records_each_live_process_caller() {
        let (kernel, root) = bootstrap(56_902);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(56_903),
                "refusal-peer".into(),
                None,
            )
            .unwrap();
        use crate::event_ring::{
            CLONE_REFUSAL, CloneRefusalProducer, contains_event, rec_clone_refusal,
        };
        assert!(root.exact_thread_is_live() && peer.exact_thread_is_live());
        rec_clone_refusal(&root, CloneRefusalProducer::RuntimeReservation);
        rec_clone_refusal(&peer, CloneRefusalProducer::AdmissionRefused);
        assert!(contains_event(
            CLONE_REFUSAL,
            root.task().key().id.raw(),
            root.thread().key().tid.raw(),
            CloneRefusalProducer::RuntimeReservation as i32
        ));
        assert!(contains_event(
            CLONE_REFUSAL,
            peer.task().key().id.raw(),
            peer.thread().key().tid.raw(),
            CloneRefusalProducer::AdmissionRefused as i32
        ));
    }

    #[test]
    fn lifecycle_abi_birth_is_resolved_by_a_second_process() {
        abi_birth_observed_by_peer(false, false, AbiExitFixture::Live);
    }

    #[test]
    fn lifecycle_abi_birth_uses_reserved_resources_after_allocator_exhaustion() {
        abi_birth_observed_by_peer(true, false, AbiExitFixture::Live);
    }

    #[test]
    fn terminal_close_makes_prepared_host_fork_lose_with_live_peer() {
        for close_before_prepare in [true, false] {
            let (kernel, root) = bootstrap(59_110);
            let peer = kernel
                .fork_task(
                    &root,
                    fork_plan(),
                    ThreadId::synthetic_for_tests(59_111),
                    "fork-race-peer".into(),
                    None,
                )
                .unwrap();
            let page = root.thread().control_lease().lifecycle();
            let live = page.live();
            let claimed = page.claimed_count();
            let reservation = kernel
                .reserve_fork(&root, fork_plan(), "must-rollback".into(), None)
                .unwrap();
            let child = reservation.child_id();
            if close_before_prepare {
                page.close();
            }
            let prepared = reservation
                .prepare_reference(ThreadId::synthetic_for_tests(59_112))
                .unwrap();
            if !close_before_prepare {
                page.close();
            }
            assert!(
                matches!(
                    prepared.commit(),
                    Err(KernelOperationError::LifecycleAdmissionBusy(_))
                ),
                "terminal close must defeat fork commit (close_before_prepare={close_before_prepare})"
            );
            assert!(
                !kernel
                    .registry()
                    .settled()
                    .read()
                    .tasks
                    .contains_key(&child)
            );
            assert_eq!(page.live(), live);
            assert_eq!(page.claimed_count(), claimed);
            assert!(peer.exact_thread_is_live());
        }
    }

    #[test]
    fn terminal_close_refuses_host_fork_admission_with_live_peer() {
        let (kernel, root) = bootstrap(59_100);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(59_101),
                "exit-admission-peer".into(),
                None,
            )
            .unwrap();
        assert!(root.exact_thread_is_live() && peer.exact_thread_is_live());
        let page = root.thread().control_lease().lifecycle();
        let live = page.live();
        let claimed = page.claimed_count();
        let _closing = carrick_core::terminal::TerminalCustody::<
            carrick_core::terminal::Process,
            carrick_core::terminal::Live,
        >::close_admission(&*page);
        assert!(
            matches!(
                kernel.reserve_fork(&root, fork_plan(), "must-lose".into(), None),
                Err(KernelOperationError::LifecycleAdmissionBusy(_))
            ),
            "terminal close must refuse host fork admission"
        );
        assert_eq!(page.live(), live);
        assert_eq!(page.claimed_count(), claimed);
        assert!(peer.exact_thread_is_live());
    }

    #[test]
    fn terminal_close_between_ledger_read_and_cas_refuses_admission() {
        let (_kernel, root) = bootstrap(9_669);
        let page = root.thread().control_lease().lifecycle();
        assert!(matches!(
            super::BirthAdmissionGuard::acquire_after_gate_read(root.task(), || page.close()),
            Err(KernelOperationError::LifecycleAdmissionBusy(_))
        ));
        assert_eq!(page.gate(), carrick_el1_abi::GateState::Closed);
    }

    #[test]
    fn lifecycle_abi_birth_uses_revision_headroom_reserved_from_host_mutations() {
        abi_birth_observed_by_peer(false, true, AbiExitFixture::Live);
    }

    #[test]
    fn lifecycle_host_adopted_abi_exit_consumes_exact_reserved_custody() {
        abi_birth_observed_by_peer(false, true, AbiExitFixture::Host);
    }

    #[test]
    fn group_exit_member_graph_retirement_does_not_retire_reaped_abi_twice() {
        abi_birth_observed_by_peer(false, false, AbiExitFixture::NativeCancelled);
    }

    #[test]
    fn raw_exit_keeps_abi_reap_custody_when_host_graph_cleanup_wins() {
        abi_birth_observed_by_peer(false, false, AbiExitFixture::Raw);
    }

    #[test]
    fn raw_exit_reap_custody_survives_task_removal_before_publication() {
        abi_birth_observed_by_peer(false, false, AbiExitFixture::RawAfterTaskRemoval);
    }

    #[derive(Clone, Copy)]
    enum AbiExitFixture {
        Live,
        Host,
        NativeCancelled,
        Raw,
        RawAfterTaskRemoval,
    }

    fn abi_birth_observed_by_peer(
        exhaust_ids: bool,
        exhaust_revisions: bool,
        exit: AbiExitFixture,
    ) {
        let (kernel, root) = bootstrap(9_670);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_671),
                "birth-observer".into(),
                None,
            )
            .unwrap();
        let sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_672),
                None,
            )
            .unwrap();
        if exhaust_revisions {
            let current = kernel
                .context(root.task().key().id, root.thread().key().tid)
                .unwrap();
            root.task()
                .exhaust_unreserved_revisions_for_test(current.revision());
            assert!(root.task().next_revision(current.revision()).is_none());
            assert!(peer.task().next_revision(peer.revision()).is_some());
        }
        let page = root.thread().control_lease().lifecycle();
        let claim = page.claim_any().unwrap();
        let entry = claim.entry();
        let identity = page.identity(entry).unwrap();
        let control = {
            let state = kernel.registry().settled().read();
            state
                .tasks
                .get(&root.task().key().id)
                .unwrap()
                .thread_pool
                .entries
                .lock()
                .iter()
                .find(|candidate| candidate.entry == entry)
                .unwrap()
                .control
                .clone()
        };
        control
            .reset_for_birth(carrick_el1_abi::BlockedMask(0x400), 0x8000, entry)
            .unwrap();
        if exhaust_ids {
            kernel.object_ids().exhaust_for_test();
        }
        page.thread_born().unwrap();
        page.record_born(
            claim,
            carrick_el1_abi::BornRecord {
                caller_task: carrick_el1_abi::El1TaskId::from_linux_tid(
                    root.thread().key().tid.raw(),
                )
                .raw(),
                caller_serial: root.thread().key().serial.raw(),
                clone_flags: (LinuxCloneFlags::THREAD
                    | LinuxCloneFlags::SIGHAND
                    | LinuxCloneFlags::VM
                    | LinuxCloneFlags::FS
                    | LinuxCloneFlags::FILES
                    | LinuxCloneFlags::DETACHED
                    | LinuxCloneFlags::SYSVSEM)
                    .bits(),
                clear_child_tid: 0x8000,
                blocked: carrick_el1_abi::BlockedMask(0x400),
            },
        )
        .unwrap();
        let tid = LinuxTid::from_abi_positive(identity.tid as i32).unwrap();
        let census = root.task_binding().capture_threads().unwrap();
        let born = census
            .iter()
            .find(|context| context.thread().key().tid == tid)
            .unwrap();
        assert_eq!(born.thread().key().serial.raw(), identity.thread_serial);
        assert!(born.thread().execution_state().generation().is_none());
        assert_eq!(born.thread().control_slot().clear_child_tid(), 0x8000);
        assert_eq!(
            peer.kernel().live_task_for_thread(None, tid),
            Some(root.task().key().id),
            "ABI birth must be visible before its first host syscall"
        );
        let adopted = kernel.context(root.task().key().id, tid).unwrap();
        assert_eq!(adopted.thread().key().serial.raw(), identity.thread_serial);
        assert_eq!(
            adopted.thread().control_lease().slot_address(),
            control.slot_address()
        );
        assert_eq!(adopted.thread().blocked_mask().raw(), 0x400);
        assert_eq!(adopted.thread().control_slot().clear_child_tid(), 0x8000);
        assert_eq!(
            page.state(entry.index()),
            Some((entry.generation(), EntryState::Published))
        );
        if matches!(
            exit,
            AbiExitFixture::Raw | AbiExitFixture::RawAfterTaskRemoval
        ) {
            kernel.exit_thread(&sibling, None).unwrap();
            assert!(root.exact_thread_is_live() && adopted.exact_thread_is_live());
            assert_eq!(page.live(), 2);
            let region = carrick_test_support::TestEl1Region::zeroed();
            // SAFETY: retained ABI-aligned region owns the zero-initialized zone.
            let zone = unsafe {
                &*region
                    .as_ptr()
                    .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                    .cast::<carrick_el1_abi::ZoneTables>()
            };
            let slot = carrick_sched_core::SlotId::new(0);
            let mm = root.shared().mm().id().raw();
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, mm, None, 0, &carrick_sched_core::OwedPasses::new());
            zone.enter_guest(slot);
            let space = zone.spaces.publish_closed(mm, 0x1000, 0x1000).unwrap();
            zone.spaces.open(space);
            zone.install_space(slot, mm).unwrap();
            let record = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: identity.tid as u64,
                    serial: identity.thread_serial,
                    mm,
                    file_table: adopted.resources().files().id().raw(),
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(
                zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
                    .is_queued()
            );
            assert_eq!(
                zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
                Some(record)
            );
            let binding = carrick_el1_abi::ExecutionBinding {
                task: carrick_core_abi::EntryTaskKey::from_raw(identity.tid as u64),
                generation: carrick_core_abi::SnapshotGeneration::from_raw(1),
                mm: carrick_core_abi::EntryMmKey::from_raw(mm),
                thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(
                    identity.thread_serial,
                ),
            };
            let mut admission = page.begin_exit(entry).unwrap();
            let terminal = carrick_core::terminal::ThreadTerminalIdentity::from_exit(
                binding,
                Some(entry),
                carrick_sched_core::process::TerminationStatus::SUCCESS,
            )
            .unwrap();
            let (custody, mut membership) = carrick_core::terminal::TerminalCustody::<
                carrick_core::terminal::Thread,
                carrick_core::terminal::Live,
            >::admitted(terminal)
            .begin()
            .reserve_member(&*page, &*control)
            .unwrap_or_else(|_| panic!("reserve"));
            custody
                .zone_retirement(&*control, &mut membership, Some(&mut admission))
                .unwrap()
                .retire_current(
                    binding,
                    carrick_el1_abi::BornInZoneSource { zone, slot },
                    record,
                    &carrick_sched_core::OwedPasses::new(),
                )
                .unwrap();
            // Actual raw-exit release has completed, but its ABI publication
            // and ledger announcement have not. A queued host claim wins here.
            kernel.exit_thread(&adopted, None).unwrap();
            assert!(!adopted.exact_thread_is_live());
            if matches!(exit, AbiExitFixture::RawAfterTaskRemoval) {
                kernel
                    .exit_task(
                        root.task().key().id,
                        super::super::LinuxWaitStatus::from_wait_encoding(0),
                        None,
                    )
                    .unwrap();
            }
            admission.commit_with_member(&*control).unwrap();
            membership.publish();
            drop(kernel.registry().settled().read());
            assert_eq!(
                page.state(entry.index()),
                Some((entry.generation(), EntryState::Reaped)),
                "host graph cleanup must retain the pending raw ABI reap"
            );
            assert_eq!(kernel.registry().thread_ledger().activity.pending(), 0);
            assert_eq!(page.live(), 1);
        } else if matches!(exit, AbiExitFixture::NativeCancelled) {
            kernel.exit_thread(&sibling, None).unwrap();
            // Two live threads share the page. The native group-close member
            // owns its live reservation and reaps its exact ABI entry before
            // the host consumes the losing job's clear-child-tid handoff.
            assert!(root.exact_thread_is_live() && adopted.exact_thread_is_live());
            assert_eq!(page.live(), 2);
            let _closing = carrick_core::terminal::TerminalCustody::<
                carrick_core::terminal::Process,
                carrick_core::terminal::Live,
            >::close_admission(&*page);
            let membership =
                carrick_core::terminal::reserve_thread_exit_membership(&*page).unwrap();
            carrick_core::lifecycle::retire_cancelled_pool_member(
                &*page, entry, &*control, membership,
            )
            .unwrap();
            assert_eq!(page.live(), 1);
            kernel
                .exit_thread(&adopted, None)
                .expect("host retires only the graph");
            assert_eq!(page.live(), 1, "native membership is consumed exactly once");
            assert!(root.exact_thread_is_live());
            assert!(!adopted.exact_thread_is_live());
            assert_eq!(
                page.state(entry.index()),
                Some((entry.generation(), EntryState::Reaped))
            );
        } else if matches!(exit, AbiExitFixture::Host) {
            let live_before_decline = page.live();
            assert!(matches!(
                kernel.exit_thread(
                    &adopted,
                    Some(crate::kernel::operations::KernelFailpoint::AfterMembershipReserve)
                ),
                Err(crate::kernel::operations::KernelOperationError::Injected(
                    crate::kernel::operations::KernelFailpoint::AfterMembershipReserve
                ))
            ));
            assert_eq!(page.live(), live_before_decline);
            assert!(
                kernel
                    .exit_thread(
                        &adopted,
                        Some(crate::kernel::operations::KernelFailpoint::BeforePublish)
                    )
                    .is_err()
            );
            assert_eq!(
                page.state(entry.index()),
                Some((entry.generation(), EntryState::Published))
            );
            kernel
                .exit_thread(&adopted, None)
                .expect("host exit uses reserved ABI retirement");
            assert_eq!(
                page.state(entry.index()),
                Some((entry.generation(), EntryState::Reaped))
            );
            assert_eq!(page.live(), 2);
            assert!(peer.exact_thread_is_live());
            assert_eq!(peer.thread().control_lease().lifecycle().live(), 1);
            assert_eq!(peer.kernel().live_task_for_thread(None, tid), None);
        }
        drop(sibling);
    }

    #[test]
    fn lifecycle_abi_exit_retires_exact_identity_before_a_peer_observes_membership() {
        let (kernel, root) = bootstrap(9_680);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_681),
                "exit-observer".into(),
                None,
            )
            .unwrap();
        let peer_sibling = kernel
            .clone_thread(
                &peer,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_683),
                None,
            )
            .unwrap();
        let sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_682),
                None,
            )
            .unwrap();
        let page = root.thread().control_lease().lifecycle();
        let claim = page.claim_any().unwrap();
        let entry = claim.entry();
        let identity = page.identity(entry).unwrap();
        let control = {
            let state = kernel.registry().settled().read();
            state
                .tasks
                .get(&root.task().key().id)
                .unwrap()
                .thread_pool
                .entries
                .lock()
                .iter()
                .find(|candidate| candidate.entry == entry)
                .unwrap()
                .control
                .clone()
        };
        control
            .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
            .unwrap();
        page.thread_born().unwrap();
        page.record_born(
            claim,
            carrick_el1_abi::BornRecord {
                caller_task: carrick_el1_abi::El1TaskId::from_linux_tid(
                    root.thread().key().tid.raw(),
                )
                .raw(),
                caller_serial: root.thread().key().serial.raw(),
                clone_flags: (LinuxCloneFlags::THREAD
                    | LinuxCloneFlags::SIGHAND
                    | LinuxCloneFlags::VM
                    | LinuxCloneFlags::FS
                    | LinuxCloneFlags::FILES)
                    .bits(),
                clear_child_tid: 0,
                blocked: carrick_el1_abi::BlockedMask(0),
            },
        )
        .unwrap();
        let tid = LinuxTid::from_abi_positive(identity.tid as i32).unwrap();
        let held = kernel.context(root.task().key().id, tid).unwrap();
        // A host retirement in another live process cannot consume the
        // child's pre-issued retirement cell.
        kernel.exit_thread(&peer_sibling, None).unwrap();
        let retirement_capacity = kernel
            .registry()
            .settled()
            .read()
            .retired_threads
            .capacity();
        page.try_exit().unwrap();
        page.begin_exit(entry).unwrap().commit().unwrap();
        assert_eq!(
            peer.kernel().live_task_for_thread(None, tid),
            None,
            "ABI exit remained visible to a peer"
        );
        assert!(root.task().thread(tid).is_none());
        assert_eq!(
            kernel
                .registry()
                .settled()
                .read()
                .retired_threads
                .capacity(),
            retirement_capacity,
            "EL1 exit allocated retirement storage after birth"
        );
        assert_eq!(
            page.state(entry.index()),
            Some((entry.generation(), EntryState::Reaped))
        );
        assert!(
            kernel.ids().is_reserved_number(tid.raw()),
            "captured identity was released early"
        );
        assert!(
            held.thread().child_tid_cleared_in_zone(),
            "the exact EL1 clear receipt must survive its ABI entry being reaped"
        );
        assert!(
            !peer_sibling.thread().child_tid_cleared_in_zone(),
            "a host graph retirement is not an EL1 clear receipt"
        );
        drop(held);
        kernel.sweep_retired_threads();
        assert!(!kernel.ids().is_reserved_number(tid.raw()));
        assert!(peer.exact_thread_is_live());
        drop(sibling);
    }

    #[test]
    fn lifecycle_host_boundary_settles_births_before_context_in_two_processes() {
        let (kernel, root) = bootstrap(9_650);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_651),
                "boundary-observer".into(),
                None,
            )
            .unwrap();
        let mut births = Vec::new();
        for (index, parent) in [&root, &peer].into_iter().enumerate() {
            let prepared = kernel
                .reserve_thread_clone(parent, thread_plan(), None)
                .unwrap()
                .prepare(ThreadId::synthetic_for_tests(9_652 + index as i32))
                .unwrap();
            let tid = prepared.tid();
            let key = prepared.record_birth();
            births.push((parent.task().clone(), tid, key));
        }
        // Reserving the peer's birth observes membership and settles the
        // first birth; the last birth remains pending at host entry.
        assert_eq!(kernel.registry().thread_ledger().pending_births(), 1);
        // No region or boundary flags are necessary: thread settlement is
        // owed on every host entry, even an ordinary forwarded syscall.
        crate::el1_delegation::settle_el1_boundary(usize::MAX, &kernel);
        for (task, tid, _) in &births {
            // Read the actual task before a context/membership lookup can
            // hide missing boundary settlement by settling it itself.
            assert!(
                task.thread(*tid).is_some(),
                "boundary left a birth invisible"
            );
        }
        for (task, tid, key) in births {
            assert_eq!(
                kernel.context(task.key().id, tid).unwrap().thread().key(),
                key
            );
        }
        assert_eq!(kernel.registry().thread_ledger().pending_births(), 0);
    }

    #[test]
    fn lifecycle_control_backing_excludes_host_objects_in_two_processes() {
        let (kernel, root) = bootstrap(9_620);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_621),
                "peer".into(),
                None,
            )
            .unwrap();
        for context in [&root, &peer] {
            let thread = context.thread();
            let object = std::ptr::from_ref(thread.as_ref()).addr();
            let slot = std::ptr::from_ref(thread.control_slot()).addr();
            assert!(
                !(object..object + std::mem::size_of_val(thread.as_ref())).contains(&slot),
                "EL1 control backing must not expose the host Thread object's pointers and locks"
            );
        }
        let first = root.thread().control_lease();
        let second = peer.thread().control_lease();
        assert_eq!(first.backing_base(), second.backing_base());
        assert_ne!(first.slot_address(), second.slot_address());
        assert_ne!(
            first.lifecycle().page_address(),
            second.lifecycle().page_address()
        );
        first.lifecycle().close();
        assert_eq!(
            root.thread().control_lease().lifecycle().gate(),
            carrick_el1_abi::GateState::Closed
        );
        assert_eq!(
            peer.thread().control_lease().lifecycle().gate(),
            carrick_el1_abi::GateState::Open
        );
        first.init_blocked(carrick_el1_abi::BlockedMask(0x400));
        assert_eq!(root.thread().blocked_mask().raw(), 0x400);
        assert_eq!(peer.thread().blocked_mask(), carrick_abi::SigSet::EMPTY);
        let kernel_lifetime = Arc::downgrade(&kernel);
        let first_task = Arc::downgrade(root.task());
        let second_task = Arc::downgrade(peer.task());
        drop(root);
        drop(peer);
        drop(kernel);
        assert!(kernel_lifetime.upgrade().is_none());
        assert!(first_task.upgrade().is_none());
        assert!(second_task.upgrade().is_none());
        assert_eq!(first.blocked().0, 0x400);
        assert_eq!(second.blocked().0, 0);
    }

    #[test]
    fn lifecycle_control_authority_survives_equal_keys_in_two_live_kernels() {
        let (_first_kernel, first) = bootstrap(9_640);
        let (_second_kernel, second) = bootstrap(9_640);
        let first_slot = first.thread().control_lease();
        let second_slot = second.thread().control_lease();
        assert_eq!(first_slot.identity(), second_slot.identity());
        assert!(first.task().owns_thread_control(&first_slot));
        assert!(second.task().owns_thread_control(&second_slot));
        assert!(!first.task().owns_thread_control(&second_slot));
        assert!(!second.task().owns_thread_control(&first_slot));
        assert_ne!(
            first_slot.lifecycle().backing_base(),
            second_slot.lifecycle().backing_base()
        );
    }

    #[test]
    fn lifecycle_adoption_retains_born_control_in_two_processes() {
        let (kernel, root) = bootstrap(9_630);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_631),
                "peer".into(),
                None,
            )
            .unwrap();
        for (index, parent) in [&root, &peer].into_iter().enumerate() {
            let claim = kernel
                .reserve_thread_clone(parent, thread_plan(), None)
                .unwrap();
            let born = claim.control_lease();
            assert_eq!(
                born.lifecycle().backing_base(),
                parent.thread().control_lease().lifecycle().backing_base()
            );
            let mask = carrick_el1_abi::BlockedMask(1 << (10 + index));
            let stack = carrick_el1_abi::AltStack {
                sp: 0x40000,
                size: 0x10000,
                flags: 0,
            };
            // EL1 has run setup before the thread's first forwarded call.
            born.init_blocked(mask);
            born.write_altstack(stack);
            born.set_robust_list(0x1230, 24);
            let child = claim
                .prepare(ThreadId::synthetic_for_tests(9_632 + index as i32))
                .unwrap()
                .commit()
                .unwrap()
                .into_context()
                .unwrap();
            let adopted = child.thread().control_lease();
            assert_eq!(
                adopted.slot_address(),
                born.slot_address(),
                "adoption copied control storage"
            );
            assert_eq!(
                adopted.identity(),
                (parent.task().key(), child.thread().key())
            );
            assert_eq!(child.thread().blocked_mask().raw(), mask.0);
            assert_eq!(adopted.read_altstack(), stack);
            assert_eq!(adopted.robust_list(), (0x1230, 24));
        }
    }

    #[test]
    fn lifecycle_identity_precedes_adoption_in_two_processes() {
        let (kernel, root) = bootstrap(9_600);
        kernel.registry().thread_ledger().set_pool_depth_for_test(0);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_601),
                "peer".into(),
                None,
            )
            .unwrap();
        let first = kernel
            .reserve_thread_clone(&root, thread_plan(), None)
            .unwrap();
        let second = kernel
            .reserve_thread_clone(&peer, thread_plan(), None)
            .unwrap();
        let reserved_first = first.key();
        let reserved_second = second.key();
        // Adoption may run in the reverse order of births. It must consume
        // identities already issued at reservation, not mint their serials.
        let second = second
            .prepare(ThreadId::synthetic_for_tests(9_603))
            .unwrap();
        let first = first.prepare(ThreadId::synthetic_for_tests(9_602)).unwrap();
        let first_key = first.prepared_execution_identity().1;
        let second_key = second.prepared_execution_identity().1;
        assert_eq!(first_key, reserved_first);
        assert_eq!(second_key, reserved_second);
        assert!(
            first_key.serial.raw() < second_key.serial.raw(),
            "identity was assigned at adoption: {first_key:?} {second_key:?}"
        );
        let first = first.commit().unwrap().into_context().unwrap();
        let second = second.commit().unwrap().into_context().unwrap();
        assert_eq!(first.thread().key(), first_key);
        assert_eq!(second.thread().key(), second_key);
        assert_eq!(first.task().key(), root.task().key());
        assert_eq!(second.task().key(), peer.task().key());
    }

    #[test]
    fn pooled_host_clone_preserves_claim_time_affinity() {
        let (kernel, root) = bootstrap(9_614);
        kernel.registry().thread_ledger().set_pool_depth_for_test(4);
        // First host clone replenishes the standing identity pool.
        let _sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_615),
                None,
            )
            .unwrap();
        assert_eq!(
            kernel
                .standing_thread_identities(root.task().key().id)
                .len(),
            4
        );
        root.thread()
            .set_affinity(carrick_hal::CpuAffinity::from_words(&[2]));
        let reserved = kernel
            .reserve_thread_clone(&root, thread_plan(), None)
            .unwrap();
        root.thread()
            .set_affinity(carrick_hal::CpuAffinity::from_words(&[4]));
        let child = reserved
            .prepare(ThreadId::synthetic_for_tests(9_616))
            .unwrap()
            .commit()
            .unwrap()
            .into_context()
            .unwrap();
        assert_eq!(
            child.thread().affinity().words()[0],
            2,
            "a revoked pool identity is a host birth, not an already-born ring task"
        );
    }

    #[test]
    fn lifecycle_clone_seed_is_bound_at_claim_in_two_processes() {
        let (kernel, root) = bootstrap(9_610);
        kernel.registry().thread_ledger().set_pool_depth_for_test(0);
        let peer = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_611),
                "peer".into(),
                None,
            )
            .unwrap();
        for (index, parent) in [&root, &peer].into_iter().enumerate() {
            let mask = carrick_abi::SigSet::from_raw(1 << (10 + index));
            let affinity = carrick_hal::CpuAffinity::from_words(&[1 << index]);
            parent.thread().store_blocked(mask);
            parent.thread().set_affinity(affinity);
            let claim = kernel
                .reserve_thread_clone(parent, thread_plan(), None)
                .unwrap();
            parent.thread().store_blocked(carrick_abi::SigSet::EMPTY);
            parent
                .thread()
                .set_affinity(carrick_hal::CpuAffinity::from_words(&[4]));
            let child = claim
                .prepare(ThreadId::synthetic_for_tests(9_612 + index as i32))
                .unwrap()
                .commit()
                .unwrap()
                .into_context()
                .unwrap();
            assert_eq!(
                child.thread().blocked_mask(),
                mask,
                "clone must inherit the claim-time mask"
            );
            assert_eq!(
                child.thread().affinity(),
                affinity,
                "clone must inherit the claim-time affinity"
            );
            assert_eq!(parent.thread().blocked_mask(), carrick_abi::SigSet::EMPTY);
        }
    }

    /// Drop `root` to real uid 1000 under a soft `RLIMIT_NPROC` of `soft`,
    /// with the default (Docker) capability set: no `CAP_SYS_ADMIN`, no
    /// `CAP_SYS_RESOURCE`.
    fn unprivileged(
        kernel: &std::sync::Arc<crate::kernel::Kernel>,
        root: &KernelContext,
        soft: u64,
    ) -> KernelContext {
        let user = kernel
            .update_credentials(root, |credentials| {
                credentials.seed_identity(USER, NsGid::new(1000));
            })
            .expect("seed unprivileged credentials");
        user.task()
            .replace_rlimit(LinuxResource::Nproc, |_| {
                Ok::<_, Infallible>(LinuxRlimit::new(soft, 8_192))
            })
            .expect("set RLIMIT_NPROC");
        user
    }

    fn is_nproc_refusal(
        result: &Result<KernelContext, KernelOperationError>,
        count: usize,
    ) -> bool {
        matches!(
            result,
            Err(KernelOperationError::ProcessLimitExceeded { uid, count: c, .. })
                if *uid == USER && *c == count
        )
    }

    /// setrlimit(2): `RLIMIT_NPROC` limits the threads of the caller's real
    /// uid; at `count >= limit` clone(2) fails with `EAGAIN`. Thread clones
    /// were not gated at all before the ledger (red: the second clone
    /// published a third thread).
    #[test]
    fn thread_clone_enforces_rlimit_nproc_per_real_uid() {
        let (kernel, root) = bootstrap(9_500);
        kernel.registry().thread_ledger().set_pool_depth_for_test(0);
        let user = unprivileged(&kernel, &root, 2);
        let sibling = kernel
            .clone_thread(
                &user,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_501),
                None,
            )
            .expect("one live thread under a limit of two admits a clone");
        let refused = kernel.clone_thread(
            &user,
            thread_plan(),
            ThreadId::synthetic_for_tests(9_502),
            None,
        );
        assert!(is_nproc_refusal(&refused, 2), "{refused:?}");
        assert_eq!(user.task().threads().len(), 2);
        drop(sibling);
    }

    /// Claimed-but-unpublished clones hold their uid credit, so two clones
    /// racing at the limit cannot both win; a dropped claim returns it.
    #[test]
    fn in_flight_thread_clones_count_against_rlimit_nproc() {
        let (kernel, root) = bootstrap(9_510);
        kernel.registry().thread_ledger().set_pool_depth_for_test(0);
        let user = unprivileged(&kernel, &root, 3);
        let first = kernel
            .reserve_thread_clone(&user, thread_plan(), None)
            .expect("first claim");
        let second = kernel
            .reserve_thread_clone(&user, thread_plan(), None)
            .expect("second claim");
        assert_eq!(kernel.registry().thread_ledger().in_flight_threads(USER), 2);
        assert!(matches!(
            kernel.reserve_thread_clone(&user, thread_plan(), None),
            Err(KernelOperationError::ProcessLimitExceeded {
                count: 3,
                limit: 3,
                ..
            })
        ));
        drop(first);
        assert_eq!(kernel.registry().thread_ledger().in_flight_threads(USER), 1);
        let third = kernel
            .reserve_thread_clone(&user, thread_plan(), None)
            .expect("a returned credit admits the next claim");
        // Publication moves the charge from the ledger to the thread claim.
        let published = second
            .prepare(ThreadId::synthetic_for_tests(9_511))
            .expect("prepare")
            .commit()
            .expect("publish");
        assert_eq!(kernel.registry().thread_ledger().in_flight_threads(USER), 1);
        assert!(matches!(
            kernel.reserve_thread_clone(&user, thread_plan(), None),
            Err(KernelOperationError::ProcessLimitExceeded { count: 3, .. })
        ));
        drop(published);
        drop(third);
    }

    /// Real uid 0 and `CAP_SYS_ADMIN`/`CAP_SYS_RESOURCE` are exempt.
    #[test]
    fn root_and_capabilities_are_exempt_from_thread_rlimit_nproc() {
        let (kernel, root) = bootstrap(9_520);
        root.task()
            .replace_rlimit(LinuxResource::Nproc, |_| {
                Ok::<_, Infallible>(LinuxRlimit::new(1, 8_192))
            })
            .expect("set RLIMIT_NPROC");
        let root_sibling = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_521),
                None,
            )
            .expect("real uid 0 is exempt");
        let user = unprivileged(&kernel, &root, 1);
        assert!(is_nproc_refusal(
            &kernel.clone_thread(
                &user,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_522),
                None
            ),
            // Both live threads carry uid 1000 now: credentials are per
            // thread and the update above re-credentialed the caller only,
            // so the root sibling still counts as uid 0.
            1,
        ));
        user.task().with_caps(|caps| {
            caps.effective |= 1u64 << crate::namespace::process::CAP_SYS_RESOURCE;
        });
        let exempt = kernel
            .clone_thread(
                &user,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_523),
                None,
            )
            .expect("CAP_SYS_RESOURCE is exempt");
        drop((root_sibling, exempt));
    }

    /// Unclaimed pool credits are promises, not threads: a fork or clone at
    /// the limit revokes them (CAS) instead of being refused, and the pool
    /// stops filling rather than hold a credit the limit cannot cover.
    #[test]
    fn standing_pool_credits_are_revoked_under_pressure() {
        let (kernel, root) = bootstrap(9_530);
        kernel.registry().thread_ledger().set_pool_depth_for_test(4);
        let user = unprivileged(&kernel, &root, 3);
        let sibling = kernel
            .clone_thread(
                &user,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_531),
                None,
            )
            .expect("first clone");
        // Two published threads + one credit reach the limit of three.
        let standing = kernel.standing_thread_identities(user.task().key().id);
        assert_eq!(standing.len(), 1, "{standing:?}");
        let child = kernel
            .fork_task(
                &user,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_532),
                "pressure".to_owned(),
                None,
            )
            .expect("the fork revokes the unclaimed credit instead of failing");
        assert!(
            kernel
                .standing_thread_identities(user.task().key().id)
                .is_empty()
        );
        assert!(is_nproc_refusal(
            &kernel.clone_thread(
                &sibling,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_533),
                None
            ),
            3,
        ));
        drop(child);
    }

    /// A tid is never issued twice while it is reserved: a standing entry
    /// is not handed to a fork, and an exited-but-unreaped thread's number
    /// stays claimed until its last context drains. FIFO claims keep a
    /// task's successive thread tids ascending.
    #[test]
    fn pooled_and_retired_tids_are_not_reused_before_reaping() {
        let (kernel, root) = bootstrap(9_540);
        kernel.registry().thread_ledger().set_pool_depth_for_test(4);
        let first = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_541),
                None,
            )
            .expect("first clone");
        let first_tid = first.thread().key().tid;
        let standing = kernel.standing_thread_identities(root.task().key().id);
        assert_eq!(standing.len(), 4);
        kernel.exit_thread(&first, None).expect("exit first thread");
        let child = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_542),
                "fork-after-pool".to_owned(),
                None,
            )
            .expect("fork");
        let child_tid = crate::kernel::ids::LinuxTid::for_task_leader(child.task().key().id);
        assert!(!standing.contains(&child_tid));
        assert_ne!(child_tid, first_tid);
        let root = kernel
            .context(root.task().key().id, root.thread().key().tid)
            .expect("refresh root");
        let second = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_543),
                None,
            )
            .expect("second clone");
        assert_eq!(second.thread().key().tid, standing[0]);
        let refilled = kernel.standing_thread_identities(root.task().key().id);
        assert!(
            !refilled.contains(&first_tid),
            "retired tid reissued: {refilled:?}"
        );
        assert!(!refilled.contains(&child_tid));
        assert!(kernel.ids().is_reserved_number(first_tid.raw()));
        drop(first);
        kernel.sweep_retired_threads();
        assert!(!kernel.ids().is_reserved_number(first_tid.raw()));
        drop((second, child));
    }

    /// The pool is owned by the task's registry record: whole-process exit
    /// releases every standing tid with it.
    #[test]
    fn task_exit_releases_standing_pool_identities() {
        let (kernel, root) = bootstrap(9_550);
        kernel.registry().thread_ledger().set_pool_depth_for_test(4);
        let child = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_551),
                "pool-owner".to_owned(),
                None,
            )
            .expect("fork");
        let sibling = kernel
            .clone_thread(
                &child,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_552),
                None,
            )
            .expect("clone");
        let standing = kernel.standing_thread_identities(child.task().key().id);
        assert_eq!(standing.len(), 4);
        assert!(
            standing
                .iter()
                .all(|tid| kernel.ids().is_reserved_number(tid.raw()))
        );
        kernel
            .exit_task_key_eventually(child.task().key(), LinuxWaitStatus::from_wait_encoding(0))
            .expect("exit child");
        assert!(
            standing
                .iter()
                .all(|tid| !kernel.ids().is_reserved_number(tid.raw()))
        );
        drop((sibling, child));
    }

    #[test]
    fn carrier_zone_source_covers_actual_thread_pool_replenishment() {
        let layout = std::alloc::Layout::new::<carrick_sched_core::ZoneTables>();
        // SAFETY: aligned complete zero-valid zone, retained by the source.
        let zone: Arc<carrick_sched_core::ZoneTables> = unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<carrick_sched_core::ZoneTables>();
            if ptr.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            Arc::from(Box::from_raw(ptr))
        };
        let source =
            Arc::new(carrick_hal::birth_serial::test_support::OwnedBirthZone::new(zone.clone()));
        let bootstrap = crate::kernel::RootBootstrap::for_reference_model(
            9560,
            ThreadId::synthetic_for_tests(9560),
            "zone-pool".into(),
        )
        .unwrap()
        .with_birth_source(source);
        let (kernel, root) = crate::kernel::Kernel::bootstrap_root(bootstrap).unwrap();
        kernel.registry().thread_ledger().set_pool_depth_for_test(4);
        let first = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9561),
                None,
            )
            .unwrap();
        let page = root.thread().control_lease().lifecycle();
        let reserved_serials = || {
            (0..page.entry_count())
                .filter_map(|index| {
                    let (generation, state) = page.state(index)?;
                    (state == carrick_el1_abi::EntryState::Reserved).then(|| {
                        page.identity(carrick_el1_abi::EntryRef::new(index as u32, generation))
                            .unwrap()
                            .thread_serial
                    })
                })
                .collect::<Vec<_>>()
        };
        let before = reserved_serials();
        assert_eq!(before.len(), 4);
        let native_unpublished = zone.serial_issuer().allocate().unwrap();
        assert!(
            before
                .iter()
                .all(|serial| *serial < native_unpublished.get())
        );
        let second = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9562),
                None,
            )
            .unwrap();
        let after = reserved_serials();
        assert_eq!(after.len(), 4);
        assert!(
            after
                .iter()
                .any(|serial| *serial > native_unpublished.get())
        );
        assert!(!after.contains(&native_unpublished.get()));
        assert_ne!(first.thread().key().serial, second.thread().key().serial);
        assert_ne!(second.thread().key().serial.raw(), native_unpublished.get());
        let later_native = zone.serial_issuer().allocate().unwrap();
        assert!(after.iter().all(|serial| *serial < later_native.get()));
    }

    /// `CARRICK_THREAD_POOL=0`: no standing entries; each clone reserves its
    /// one entry at clone time through the same claim.
    #[test]
    fn pool_depth_zero_reserves_one_entry_at_clone_time() {
        let (kernel, root) = bootstrap(9_560);
        kernel.registry().thread_ledger().set_pool_depth_for_test(0);
        let first = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_561),
                None,
            )
            .expect("first clone");
        let second = kernel
            .clone_thread(
                &root,
                thread_plan(),
                ThreadId::synthetic_for_tests(9_562),
                None,
            )
            .expect("second clone");
        assert!(
            kernel
                .standing_thread_identities(root.task().key().id)
                .is_empty()
        );
        assert_eq!(
            second.thread().key().tid.raw(),
            first.thread().key().tid.raw() + 1
        );
        drop((first, second));
    }

    /// A membership read settles recorded births first: the thread is
    /// invisible in the raw task graph until a settled view is taken, and
    /// every membership reader takes one.
    #[test]
    fn membership_read_settles_recorded_births() {
        let (kernel, root) = bootstrap(9_570);
        let prepared = kernel
            .reserve_thread_clone(&root, thread_plan(), None)
            .expect("claim")
            .prepare(ThreadId::synthetic_for_tests(9_571))
            .expect("prepare");
        let tid = prepared.tid();
        let key = prepared.record_birth();
        assert_eq!(kernel.registry().thread_ledger().pending_births(), 1);
        assert!(root.task().thread(tid).is_none());
        assert_eq!(
            kernel.live_task_for_thread(None, tid),
            Some(root.task().key().id)
        );
        assert_eq!(kernel.registry().thread_ledger().pending_births(), 0);
        assert!(root.task().thread(tid).is_some());
        assert!(kernel.exact_thread_for_scheduler(key).is_some());
    }

    /// A second live process resolves the thread-directed signal target of a
    /// thread born in another process, both by tid alone (`kill`/`tkill`)
    /// and with the tgid (`tgkill`).
    #[test]
    fn second_process_resolves_signal_target_of_born_thread() {
        let (kernel, root) = bootstrap(9_580);
        let other = kernel
            .fork_task(
                &root,
                fork_plan(),
                ThreadId::synthetic_for_tests(9_581),
                "observer".to_owned(),
                None,
            )
            .expect("second process");
        let root = kernel
            .context(root.task().key().id, root.thread().key().tid)
            .expect("refresh root");
        let prepared = kernel
            .reserve_thread_clone(&root, thread_plan(), None)
            .expect("claim")
            .prepare(ThreadId::synthetic_for_tests(9_582))
            .expect("prepare");
        let tid = prepared.tid();
        let key = prepared.record_birth();
        let observed = other.kernel().live_keys_for_thread(None, tid);
        assert_eq!(observed, Some((root.task().key(), key)));
        assert_eq!(
            other
                .kernel()
                .live_task_for_thread(Some(root.task().key().id), tid),
            Some(root.task().key().id)
        );
        assert_eq!(
            other
                .kernel()
                .live_task_for_thread(Some(other.task().key().id), tid),
            None
        );
    }
}
