//! The single Linux ordinal-to-family routing table.
use crate::abi::entry::SyscallResult;
use crate::identity::IdentityCall;
use crate::ipc::IpcCall;
use crate::lifecycle::{LifecycleCall, LifecycleOutcome};
use crate::sysinfo::SysinfoCall;
use carrick_core_abi::EntryContext;
pub use carrick_personality_api::SyscallFrame;
use carrick_syscall_abi::CanonicalNr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnonymousCall {
    Brk,
    Munmap,
    Mremap,
    Mmap,
    Mprotect,
    Madvise,
}

impl AnonymousCall {
    /// Canonical anonymous-memory ordinals shared by the native ISA venues.
    pub const fn from_canonical(ordinal: CanonicalNr) -> Option<Self> {
        match ordinal.raw() {
            214 => Some(Self::Brk),
            215 => Some(Self::Munmap),
            216 => Some(Self::Mremap),
            222 => Some(Self::Mmap),
            226 => Some(Self::Mprotect),
            233 => Some(Self::Madvise),
            _ => None,
        }
    }
}

pub use crate::sched::SchedCall;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Family {
    Anonymous(AnonymousCall),
    Read,
    Write,
    EpollWait,
    Lifecycle(LifecycleCall),
    Sched(SchedCall),
    Signal(crate::signal::SignalCall),
    /// Signal-interruptible sleeps, served by the signal wait owner.
    Sleep(crate::sleep::SleepCall),
    ClockGetres,
    ClockGettime,
    RealtimeAlias,
    Times,
    Futex,
    InotifyAdd,
    InotifyRemove,
    FileSeek,
    FilePositioned,
    AllocatorControl,
    SignalReturn,
    Poll,
    Descriptor,
    Identity(IdentityCall),
    Sysinfo(SysinfoCall),
    Ipc(IpcCall),
    /// Typed native service (entropy on both ISAs, image replacement on ARM)
    /// after the shared entry owner authenticates the handoff.
    NativeService,
    /// Path operation served through the caller's native file authority.
    NativeHostFile,
    Unported,
}

/// A family implementation reports semantic progress; only this Linux owner
/// turns it into the entry's completion/continuation decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FamilyCompletion {
    HostCustody,
    /// Authenticated handoff to a carrier-owned native service. This is not
    /// an unported host crossing and must retain that distinction to EL1.
    NativeService,
    /// Exact file service, with no host syscall replay. Completion copies
    /// the carrier's bounded reply through the retained ring continuation.
    NativeHostFile,
    FrameRestored,
    Complete(i64),
    CompleteWithWork(i64),
    Switched(i64),
    SwitchedWithWork(i64),
    AccountedSwitched(i64),
    CommitOwed(i64),
    Suspended,
    Forward,
    Handback,
    AccountedComplete(i64),
    AccountedForward,
    AccountedSuspended,
}

/// Retained IPC/futex progress before the single entry owner settles the turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcServed {
    Forward,
    Returned { switched: bool },
    Idle,
    Handback,
}

impl From<carrick_core_abi::Served> for IpcServed {
    fn from(served: carrick_core_abi::Served) -> Self {
        match served {
            carrick_core_abi::Served::Returned { switched } => Self::Returned { switched },
            carrick_core_abi::Served::Idle => Self::Idle,
        }
    }
}

/// Preserve already-accounted MM work without completing a parked/switch turn.
pub fn accounted_scheduler_effect(
    served: carrick_core_abi::Served,
    result: i64,
) -> FamilyCompletion {
    match served {
        carrick_core_abi::Served::Returned { switched: true } => {
            FamilyCompletion::AccountedSwitched(result)
        }
        carrick_core_abi::Served::Returned { switched: false } => {
            FamilyCompletion::AccountedComplete(result)
        }
        carrick_core_abi::Served::Idle => FamilyCompletion::AccountedSuspended,
    }
}

/// A switched frame belongs to its successor; only an unswitched return records
/// this call's original argument. Park/handback cannot fall through to file I/O.
pub fn transfer_effect(
    task: &crate::abi::entry::LinuxTaskState,
    original: u64,
    result: i64,
    disposition: IpcServed,
) -> FamilyCompletion {
    match disposition {
        IpcServed::Returned { switched: false } => {
            task.orig_arg0
                .store(original, core::sync::atomic::Ordering::Relaxed);
            FamilyCompletion::Complete(result)
        }
        IpcServed::Returned { switched: true } => FamilyCompletion::Switched(result),
        IpcServed::Idle => FamilyCompletion::Suspended,
        IpcServed::Forward => FamilyCompletion::Forward,
        IpcServed::Handback => FamilyCompletion::Handback,
    }
}

/// The test-control primitive already accounts its own diagnostic completion.
/// Pending work retains the original argument without fabricating task admission.
pub fn allocator_effect(
    task: Option<&crate::abi::entry::LinuxTaskState>,
    original: u64,
    result: crate::abi::entry::SyscallResult,
) -> FamilyCompletion {
    if let Some(task) = task
        && task.has_pending_host_work()
    {
        task.orig_arg0
            .store(original, core::sync::atomic::Ordering::Relaxed);
        return FamilyCompletion::CompleteWithWork(result.raw());
    }
    FamilyCompletion::AccountedComplete(result.raw())
}

/// Diagnostic lowering for the lifecycle entry-work refusal.
#[derive(Clone, Copy)]
pub struct LifecycleWorkCounters<'a> {
    pub exit: &'a core::sync::atomic::AtomicU64,
    pub clone: &'a core::sync::atomic::AtomicU64,
}
impl LifecycleWorkCounters<'_> {
    pub fn declined(&self, ordinal: u64) {
        let counter = match ordinal {
            93 => self.exit,
            220 => self.clone,
            _ => return,
        };
        counter.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Borrowed diagnostic arrays; Linux owns their ordinal indexing/publication.
#[derive(Clone, Copy)]
pub struct EntryCounters<'a> {
    pub served: &'a [core::sync::atomic::AtomicU64],
    pub forwarded: &'a [core::sync::atomic::AtomicU64],
}
impl EntryCounters<'_> {
    pub fn served(&self, ordinal: u64) {
        if let Some(counter) = self.served.get(ordinal as usize) {
            counter.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    pub fn forwarded(&self, ordinal: u64) {
        if let Some(counter) = self.forwarded.get(ordinal as usize) {
            counter.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Temporary order-5 seam for families whose bodies move in orders 6-9.
/// Methods disappear with their named order; implementations never select a
/// different family and never publish entry completion.
pub trait PendingFamilies<'a, C: EntryContext + 'a = carrick_sched_core::ThreadCtx> {
    fn resume_owned_continuation(&mut self) -> Option<LifecycleOutcome> {
        None
    }
    /// The native ABI and current venue jointly admit the poll family.
    fn may_serve_poll(&self) -> bool {
        false
    }
    fn may_serve_descriptor(&self) -> bool {
        false
    }
    fn take_handoff_receipt(&mut self) -> Option<carrick_core_abi::EntryHandoffReceipt<C>> {
        None
    }
    fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
        carrick_guest_arch::GuestIsa::Aarch64
    }
    fn binding(&self) -> Option<carrick_core_abi::ExecutionBinding>;
    fn record_source(&self) -> Option<carrick_core_abi::BornInZoneSource<'a, C>> {
        None
    }
    fn anonymous_venue(
        &mut self,
    ) -> Option<&mut dyn crate::pending_anonymous::PendingAnonymousVenue> {
        None
    }
    fn file_venue(&mut self) -> Option<&mut dyn crate::pending_file::PendingFileVenue> {
        None
    }
    fn sched_venue(&mut self) -> Option<&mut dyn crate::sched::SchedVenue> {
        None
    }
    fn task_state(&self) -> Option<&crate::abi::entry::LinuxTaskState> {
        None
    }
    fn entry_counters(&self) -> Option<EntryCounters<'_>> {
        None
    }
    fn prepare_anonymous(&mut self) -> Option<FamilyCompletion> {
        self.anonymous_venue()?.park_prepared()
    }
    fn host_work(&self) -> bool {
        self.task_state()
            .is_some_and(crate::abi::entry::LinuxTaskState::has_pending_host_work)
    }
    /// Unsettled EL1 return work (`PENDING_HOST_WORK_BIT | PENDING_SERVED_RELEASE_BIT`),
    /// distinct from an asynchronous host preemption kick (`PENDING_HOST_KICK_BIT`).
    /// Pre-service and post-IPC decline gates require owed return work; an async
    /// kick lets in-ring syscalls complete and still exits `WithWork` via `host_work()` (#4142).
    fn owed_return_work(&self) -> bool {
        match self.task_state() {
            Some(state) if state.has_pending_host_work() => state.has_owed_return_work(),
            _ => self.host_work(),
        }
    }
    /// This venue settles earlier host work before an owned wait can park and
    /// after signal-frame restoration before guest return. Only such venues
    /// may pass those calls through the generic pending-work gate.
    fn settles_owed_work_at_continuation_boundary(&self) -> bool {
        false
    }
    /// Who completes a call this venue answered in ring.
    fn returned_call_completer(&self) -> CallCompleter {
        CallCompleter::Ring
    }
    fn resumes_operation(&self) -> bool {
        false
    }
    /// Rewind the call onto its syscall instruction with its first argument
    /// restored, so the guest makes the same call again once this venue's
    /// work boundary has settled the owed host work. `false`: the frame names
    /// no call to rerun.
    fn rerun_after_owed_work(&mut self, _original_argument0: u64) -> bool {
        false
    }
    fn ipc_available(&self) -> bool {
        false
    }
    /// A native child with a reservation owner may finish a non-fixed
    /// private anonymous mmap before publishing earlier completion work.
    fn may_complete_advisory_mmap_before_work(&self) -> bool {
        false
    }
    fn native_descriptor_owner(&self) -> bool {
        false
    }
    fn native_host_file(&mut self) -> FamilyCompletion {
        FamilyCompletion::Forward
    }
    fn lifecycle_available(&self) -> bool {
        false
    }
    fn lifecycle_work_counters(&self) -> Option<LifecycleWorkCounters<'_>> {
        None
    }
    fn anonymous_declined_for_work(&self, _: u64) {}
    /// The family was declined for pending host work before it was offered
    /// to its owner (so the owner never counted its own leave).
    fn declined_before_service(&self, _: u64) {}
    fn declined_for_work(&self, ordinal: u64) {
        if let Some(counters) = self.lifecycle_work_counters() {
            counters.declined(ordinal);
        }
        self.anonymous_declined_for_work(ordinal);
    }
    fn record_served(&self, ordinal: u64) {
        if let Some(counters) = self.entry_counters() {
            counters.served(ordinal);
        }
    }
    fn record_forwarded(&self, ordinal: u64) {
        if let Some(counters) = self.entry_counters() {
            counters.forwarded(ordinal);
        }
    }
    /// Host crossing set governing which syscalls may forward to the host.
    fn crossing_set(&self) -> crate::crossing::HostCrossingSet;
    /// Whether this context enforces its ISA's unported-call allowlist.
    fn ring_first_strict(&self) -> bool {
        false
    }
    /// Captured guest-native ordinal; absent frames count in the unknown bucket.
    fn native_number(&self) -> Option<carrick_syscall_abi::NativeNr> {
        None
    }
    /// Resolve the crossing's descriptor operand before the crossing table
    /// evaluates the syscall ordinal (see [`OperandSpec::fd_operand`]).
    fn preflight_host_crossing(&mut self, _ordinal: u64) -> HostCrossingPreflight {
        HostCrossingPreflight::Proceed
    }
    /// Offer an unserved call to the venue's retained host-file staging
    /// before the crossing table can refuse it, as ARM stages ahead of its
    /// operation route. `true` means the venue retained a staged answer
    /// and owns its completion.
    fn stage_native_host_file(&mut self) -> bool {
        false
    }
    /// The stage just retained names no host request: the call stays with
    /// its ring owner.
    fn staged_for_ring_owner(&self) -> bool {
        false
    }
    /// Record a policy refusal together with its caller provenance.
    fn record_refusal(&self, _bucket: usize) {}
    fn publish_forward_work(&self, original_argument0: u64) {
        if let Some(task) = self.task_state() {
            // No family ran: after owed work drains the execution owner must
            // retry the original call, never treat its argument as a result.
            task.record_forward_work(original_argument0);
        }
    }
    fn publish_rerun_work(&self, original_argument0: u64) {
        if let Some(task) = self.task_state() {
            // The frame is already rewound onto its syscall instruction with
            // `original_argument0` restored: resume without restart or return.
            task.record_rerun_work(original_argument0);
        }
    }
    fn publish_work(&self, commit: bool) {
        if let Some(task) = self.task_state() {
            if commit {
                task.record_commit_owed(task.orig_arg0.load(core::sync::atomic::Ordering::Relaxed));
            } else {
                task.record_completed_with_work();
            }
        }
    }
    fn file_write(&mut self) -> FamilyCompletion {
        self.file_seek()
    }

    /// Removed by order 7.
    fn anonymous(&mut self, call: AnonymousCall) -> FamilyCompletion {
        self.anonymous_venue()
            .map_or(FamilyCompletion::Forward, |venue| {
                crate::pending_anonymous::serve(call, venue)
            })
    }
    /// Removed by order 8.
    fn read(&mut self) -> FamilyCompletion {
        FamilyCompletion::Forward
    }
    /// Removed by order 8.
    fn write(&mut self) -> FamilyCompletion {
        FamilyCompletion::Forward
    }
    /// Removed by order 8.
    fn epoll_wait(&mut self) -> FamilyCompletion {
        FamilyCompletion::Forward
    }
    fn lifecycle_native(&mut self) -> Option<&mut dyn crate::lifecycle::LifecycleNative<'a>> {
        None
    }
    fn identity_native(&mut self) -> Option<&mut dyn crate::identity::IdentityNative<'a>> {
        None
    }
    fn sysinfo_native(&mut self) -> Option<&mut dyn crate::sysinfo::SysinfoNative<'a>> {
        None
    }
    fn ipc_native(&mut self) -> Option<&mut dyn crate::ipc::IpcNative<'a>> {
        None
    }
    /// A clock venue must have the current native process's copyout authority.
    fn time_native(&mut self) -> Option<&mut dyn crate::lifecycle::LifecycleNative<'a>> {
        None
    }
    fn signal_native(&mut self) -> Option<&mut dyn crate::signal::SignalNative<'a>> {
        None
    }
    fn original_argument0(&self) -> u64;
    fn install_result(&mut self, result: SyscallResult);
    /// Removed by order 8.
    fn futex(&mut self) -> FamilyCompletion {
        FamilyCompletion::Forward
    }
    /// Removed by order 9.
    fn inotify_add(&mut self) -> FamilyCompletion {
        self.file_venue()
            .map_or(FamilyCompletion::Forward, |venue| {
                let original = venue.original_argument0();
                let result = venue.inotify_add();
                crate::pending_file::watch_effect(
                    venue,
                    result,
                    original,
                    crate::pending_file::WatchEffect::Added,
                )
            })
    }
    /// Removed by order 9.
    fn inotify_remove(&mut self) -> FamilyCompletion {
        self.file_venue()
            .map_or(FamilyCompletion::Forward, |venue| {
                let original = venue.original_argument0();
                let result = venue.inotify_remove();
                crate::pending_file::watch_effect(
                    venue,
                    result,
                    original,
                    crate::pending_file::WatchEffect::Removed,
                )
            })
    }
    /// Removed by order 9.
    fn file_read(&mut self) -> FamilyCompletion {
        self.file_venue()
            .map_or(FamilyCompletion::Forward, crate::pending_file::serve_read)
    }
    /// Removed by order 9.
    fn file_seek(&mut self) -> FamilyCompletion {
        self.file_venue()
            .map_or(FamilyCompletion::Forward, |venue| {
                let ordinal = venue.ordinal();
                crate::pending_file::serve_file(venue, ordinal)
            })
    }
    /// Removed by order 9.
    fn file_positioned(&mut self, _: u64) -> FamilyCompletion {
        self.file_seek()
    }
    /// Test-only allocator family, removed with its control ABI.
    fn allocator_control(&mut self) -> FamilyCompletion {
        FamilyCompletion::Forward
    }
    fn poll(&mut self) -> FamilyCompletion {
        FamilyCompletion::Forward
    }
    fn descriptor(&mut self) -> FamilyCompletion {
        FamilyCompletion::Forward
    }
}

/// The sole ordinal routing decision and family completion owner.
fn serve_family<'a, C: EntryContext + 'a>(
    family: Family,
    ordinal: u64,
    pending: &mut dyn PendingFamilies<'a, C>,
) -> FamilyRun {
    if let Family::Lifecycle(call) = family {
        let original = pending.original_argument0();
        return pending
            .lifecycle_native()
            .and_then(|native| crate::lifecycle::invoke(call, native))
            .map_or(FamilyCompletion::Forward.into(), |outcome| {
                let returned = match outcome {
                    LifecycleOutcome::Redispatch | LifecycleOutcome::HostCustody => None,
                    LifecycleOutcome::Returned { result, .. } => Some((result, original)),
                    LifecycleOutcome::Transferred { .. } => None,
                };
                FamilyRun {
                    return_venue: ReturnVenue::Native,
                    completion: crate::lifecycle::lifecycle_effect(&outcome),
                    returned,
                    forward_reason: ForwardReason::FamilyFallback,
                }
            });
    }
    if let Family::Identity(call) = family {
        let original = pending.original_argument0();
        return pending
            .identity_native()
            .and_then(|native| crate::identity::invoke(call, native))
            .map_or(
                FamilyRun {
                    return_venue: ReturnVenue::Native,
                    completion: FamilyCompletion::Forward,
                    returned: None,
                    // An absent/unported owner must still enter crossing policy.
                    forward_reason: ForwardReason::Unported,
                },
                |result| FamilyRun {
                    return_venue: ReturnVenue::Native,
                    completion: FamilyCompletion::Complete(result.raw()),
                    returned: Some((result, original)),
                    forward_reason: ForwardReason::FamilyFallback,
                },
            );
    }
    if let Family::Sysinfo(call) = family {
        use crate::sysinfo::SysinfoOutcome;
        let original = pending.original_argument0();
        let Some(outcome) = pending
            .sysinfo_native()
            .and_then(|native| crate::sysinfo::invoke(call, native))
        else {
            return FamilyRun {
                return_venue: ReturnVenue::Native,
                completion: FamilyCompletion::Forward,
                returned: None,
                // An absent/unported owner must still enter crossing policy.
                forward_reason: ForwardReason::Unported,
            };
        };
        // Guest memory belongs to the process's memory owner. It finishes
        // an output after the call's effects, or prepares an input and
        // reruns the call; a page it has not supplied yet is never EFAULT.
        let outcome = match outcome {
            SysinfoOutcome::Returned(result) => crate::lifecycle::LifecycleOutcome::Returned {
                result,
                work: false,
            },
            // The copy is tried once here, as the signal family's setup
            // outputs are (`copy_setup_output`): a written page is done and a
            // bad address is EFAULT. Only a page the venue can't write yet
            // goes to the memory owner, which waits for it and finishes the
            // record without running the call again.
            SysinfoOutcome::Output {
                address,
                bytes,
                result,
            } => {
                use carrick_core::user_copy::CopyOutcome;
                let attempt = pending
                    .sysinfo_native()
                    .map(|native| native.copy_out(address, &bytes));
                let efault = crate::lifecycle::LifecycleOutcome::Returned {
                    result: SyscallResult::from_errno(carrick_syscall_abi::LINUX_EFAULT),
                    work: false,
                };
                match attempt {
                    Some(CopyOutcome::Done) => crate::lifecycle::LifecycleOutcome::Returned {
                        result,
                        work: false,
                    },
                    Some(CopyOutcome::NotYet(_)) => match pending.time_native() {
                        Some(owner) => {
                            owner.finish_time_output([Some((address, bytes)), None], result)
                        }
                        // No memory owner on this venue: its own copy is final.
                        None => efault,
                    },
                    Some(CopyOutcome::Fault) | None => efault,
                }
            }
            SysinfoOutcome::Input(request) => match pending.time_native() {
                Some(owner) => owner.wait_guest_copy(request),
                None => crate::lifecycle::LifecycleOutcome::Returned {
                    result: SyscallResult::from_errno(carrick_syscall_abi::LINUX_EFAULT),
                    work: false,
                },
            },
        };
        let returned = match outcome {
            crate::lifecycle::LifecycleOutcome::Returned { result, .. } => Some((result, original)),
            _ => None,
        };
        return FamilyRun {
            return_venue: ReturnVenue::Native,
            completion: crate::lifecycle::lifecycle_effect(&outcome),
            returned,
            forward_reason: ForwardReason::FamilyFallback,
        };
    }
    if let Family::Ipc(call) = family {
        let original = pending.original_argument0();
        let Some(native) = pending.ipc_native() else {
            return FamilyRun {
                return_venue: ReturnVenue::Native,
                completion: FamilyCompletion::Forward,
                returned: None,
                forward_reason: ForwardReason::Unported,
            };
        };
        let outcome = crate::ipc::invoke(call, native);
        let (completion, returned) = match outcome {
            crate::ipc::IpcOutcome::Returned(result) => (
                FamilyCompletion::Complete(result.raw()),
                Some((result, original)),
            ),
            crate::ipc::IpcOutcome::Suspended => (FamilyCompletion::Suspended, None),
        };
        return FamilyRun {
            return_venue: ReturnVenue::Native,
            completion,
            returned,
            forward_reason: ForwardReason::FamilyFallback,
        };
    }
    if let Family::Signal(call) = family {
        if call == crate::signal::SignalCall::RestartSyscall
            && pending
                .signal_native()
                .and_then(|native| native.process_signals())
                .is_some_and(|signals| signals.has_poll_restart())
        {
            let original = pending.original_argument0();
            let completion = pending.poll();
            let returned = match completion {
                FamilyCompletion::Complete(value)
                | FamilyCompletion::CompleteWithWork(value)
                | FamilyCompletion::AccountedComplete(value)
                | FamilyCompletion::CommitOwed(value) => {
                    Some((SyscallResult::new(value), original))
                }
                _ => None,
            };
            return FamilyRun {
                return_venue: ReturnVenue::Native,
                completion,
                returned,
                forward_reason: ForwardReason::FamilyFallback,
            };
        }
        let original = pending.original_argument0();
        return pending
            .signal_native()
            .and_then(|native| crate::signal::invoke(call, native))
            .map_or(FamilyCompletion::Forward.into(), |outcome| {
                let returned = match outcome {
                    crate::signal::SignalOutcome::Returned { result, .. } => {
                        Some((result, original))
                    }
                    crate::signal::SignalOutcome::Transferred { .. }
                    | crate::signal::SignalOutcome::Restored => None,
                };
                FamilyRun {
                    return_venue: ReturnVenue::Native,
                    completion: crate::signal::signal_effect(&outcome),
                    returned,
                    forward_reason: ForwardReason::FamilyFallback,
                }
            });
    }
    if matches!(
        family,
        Family::ClockGetres | Family::ClockGettime | Family::RealtimeAlias | Family::Times
    ) {
        let original = pending.original_argument0();
        let outcome = pending.time_native().and_then(|native| match family {
            Family::ClockGetres => Some(crate::time::clock_getres(native)),
            Family::ClockGettime => crate::time::clock_gettime(native),
            Family::RealtimeAlias => crate::time::realtime_alias(ordinal, native),
            Family::Times => crate::time::times(native),
            _ => unreachable!(),
        });
        let Some(outcome) = outcome else {
            return FamilyRun {
                return_venue: ReturnVenue::Native,
                completion: FamilyCompletion::Forward,
                returned: None,
                forward_reason: ForwardReason::Unported,
            };
        };
        let returned = match outcome {
            crate::lifecycle::LifecycleOutcome::Returned { result, .. } => Some((result, original)),
            _ => None,
        };
        return FamilyRun {
            return_venue: ReturnVenue::Native,
            completion: crate::lifecycle::lifecycle_effect(&outcome),
            returned,
            forward_reason: ForwardReason::FamilyFallback,
        };
    }
    if let Family::Sleep(call) = family {
        let original = pending.original_argument0();
        let isa = pending.guest_isa();
        let crossing = pending.crossing_set();
        return pending
            .signal_native()
            .and_then(|native| crate::sleep::invoke(call, isa, crossing, native))
            .map_or(FamilyCompletion::Forward.into(), |outcome| {
                let returned = match outcome {
                    crate::signal::SignalOutcome::Returned { result, .. } => {
                        Some((result, original))
                    }
                    crate::signal::SignalOutcome::Transferred { .. }
                    | crate::signal::SignalOutcome::Restored => None,
                };
                FamilyRun {
                    return_venue: ReturnVenue::Native,
                    completion: crate::signal::signal_effect(&outcome),
                    returned,
                    forward_reason: ForwardReason::FamilyFallback,
                }
            });
    }
    let mut returned = None;
    let completion = match family {
        Family::Anonymous(call) => {
            // A native venue can retain a separate operation frame. Transport
            // its completed result through the same authenticated finish as
            // lifecycle results; never replay or alter a switched context.
            let original = pending.original_argument0();
            let completion = pending.anonymous(call);
            returned = match completion {
                FamilyCompletion::Complete(value)
                | FamilyCompletion::CompleteWithWork(value)
                | FamilyCompletion::AccountedComplete(value)
                | FamilyCompletion::CommitOwed(value) => {
                    Some((SyscallResult::new(value), original))
                }
                _ => None,
            };
            completion
        }
        Family::Read => pending.read(),
        Family::Write => pending.write(),
        Family::EpollWait => pending.epoll_wait(),
        Family::Lifecycle(_) => FamilyCompletion::Forward,
        Family::Sched(call) => {
            let original = pending.original_argument0();
            match pending.sched_venue() {
                Some(venue) => {
                    let completion = crate::sched::serve_sched(call, venue);
                    returned = match completion {
                        FamilyCompletion::Complete(value)
                        | FamilyCompletion::CompleteWithWork(value)
                        | FamilyCompletion::AccountedComplete(value)
                        | FamilyCompletion::CommitOwed(value) => {
                            Some((SyscallResult::new(value), original))
                        }
                        _ => None,
                    };
                    completion
                }
                None if call == SchedCall::Yield => {
                    returned = Some((SyscallResult::new(0), original));
                    FamilyCompletion::Complete(0)
                }
                None => FamilyCompletion::Forward,
            }
        }
        Family::Identity(_) => FamilyCompletion::Forward,
        Family::Sysinfo(_) => FamilyCompletion::Forward,
        Family::Ipc(_) => FamilyCompletion::Forward,
        Family::NativeService => FamilyCompletion::NativeService,
        Family::NativeHostFile => pending.native_host_file(),
        Family::Signal(_)
        | Family::Sleep(_)
        | Family::ClockGetres
        | Family::ClockGettime
        | Family::RealtimeAlias
        | Family::Times => FamilyCompletion::Forward,
        Family::Futex => {
            let original = pending.original_argument0();
            let completion = pending.futex();
            returned = match completion {
                FamilyCompletion::Complete(value)
                | FamilyCompletion::CompleteWithWork(value)
                | FamilyCompletion::AccountedComplete(value)
                | FamilyCompletion::CommitOwed(value) => {
                    Some((SyscallResult::new(value), original))
                }
                // A switched frame belongs to the successor; suspension and
                // redispatch retain the caller's original arguments.
                _ => None,
            };
            completion
        }
        Family::InotifyAdd => pending.inotify_add(),
        Family::InotifyRemove => pending.inotify_remove(),
        Family::FileSeek => pending.file_seek(),
        Family::FilePositioned => pending.file_positioned(ordinal),
        Family::AllocatorControl => pending.allocator_control(),
        Family::SignalReturn => FamilyCompletion::Handback,
        Family::Poll => {
            let original = pending.original_argument0();
            let completion = pending.poll();
            returned = match completion {
                FamilyCompletion::Complete(value)
                | FamilyCompletion::CompleteWithWork(value)
                | FamilyCompletion::AccountedComplete(value)
                | FamilyCompletion::CommitOwed(value) => {
                    Some((SyscallResult::new(value), original))
                }
                _ => None,
            };
            completion
        }
        Family::Descriptor => {
            let original = pending.original_argument0();
            let completion = pending.descriptor();
            returned = match completion {
                FamilyCompletion::Complete(value)
                | FamilyCompletion::CompleteWithWork(value)
                | FamilyCompletion::AccountedComplete(value)
                | FamilyCompletion::CommitOwed(value) => {
                    Some((SyscallResult::new(value), original))
                }
                _ => None,
            };
            completion
        }
        Family::Unported => FamilyCompletion::Forward,
    };
    FamilyRun {
        return_venue: if family == Family::Futex {
            ReturnVenue::InZone
        } else {
            ReturnVenue::Native
        },
        completion,
        returned,
        forward_reason: if family == Family::Unported
            || (matches!(family, Family::Sched(_)) && completion == FamilyCompletion::Forward)
            || (matches!(family, Family::Ipc(_)) && completion == FamilyCompletion::Forward)
        {
            ForwardReason::Unported
        } else {
            ForwardReason::FamilyFallback
        },
    }
}

/// Route one AArch64 Linux ordinal. Family implementations are temporary
/// EL1 traits until orders 6-9 move their semantic bodies; they never choose
/// another family or own completion.
pub const fn route_aarch64(ordinal: u64, allocator_control: u64) -> Family {
    // Native ARM signal calls share the process owner used by x86.
    match ordinal {
        132 => Family::Lifecycle(LifecycleCall::SigAltStack),
        135 => Family::Lifecycle(LifecycleCall::SigProcMask),
        134 => Family::Signal(crate::signal::SignalCall::RtSigaction),
        139 => Family::Signal(crate::signal::SignalCall::RtSigreturn),
        221 | 281 => Family::NativeService,
        _ => route_shared(ordinal, allocator_control),
    }
}

const fn route_shared(ordinal: u64, allocator_control: u64) -> Family {
    if let Some(call) = AnonymousCall::from_canonical(CanonicalNr::new(ordinal)) {
        return Family::Anonymous(call);
    }
    match ordinal {
        nr if nr == crate::crossing::nr::GETRANDOM.raw() => Family::NativeService,
        nr if nr == crate::crossing::nr::READLINKAT.raw() => Family::NativeHostFile,
        63 | 65 => Family::Read,
        64 | 66 => Family::Write,
        // A ring stream end's datagram-less send and receive are its write
        // and read (#2361); a host socket's decline crosses as before.
        nr if nr == crate::crossing::nr::RECVFROM.raw() => Family::Read,
        nr if nr == crate::crossing::nr::SENDTO.raw() => Family::Write,
        // splice and tee between two ring pipes are a transfer the IPC
        // authority serves whole (#1790); any other pair is its decline.
        nr if nr == crate::crossing::nr::SPLICE.raw() => Family::Write,
        nr if nr == crate::crossing::nr::TEE.raw() => Family::Write,
        20 | 21 => Family::Descriptor,
        22 | 441 => Family::EpollWait,
        62 => Family::FileSeek,
        67 | 68 => Family::FilePositioned,
        27 => Family::InotifyAdd,
        28 => Family::InotifyRemove,
        98 => Family::Futex,
        nr if nr == crate::crossing::nr::NANOSLEEP.raw() => {
            Family::Sleep(crate::sleep::SleepCall::Nanosleep)
        }
        nr if nr == crate::crossing::nr::CLOCK_NANOSLEEP.raw() => {
            Family::Sleep(crate::sleep::SleepCall::ClockNanosleep)
        }
        nr if nr == carrick_syscall_abi::nr::GETITIMER.raw() => Family::Signal(
            crate::signal::SignalCall::Itimer(crate::itimer::ItimerCall::Getitimer),
        ),
        nr if nr == carrick_syscall_abi::nr::SETITIMER.raw() => Family::Signal(
            crate::signal::SignalCall::Itimer(crate::itimer::ItimerCall::Setitimer),
        ),
        nr if nr == crate::crossing::nr::CLOCK_GETRES.raw() => Family::ClockGetres,
        nr if nr == crate::crossing::nr::CLOCK_GETTIME.raw() => Family::ClockGettime,
        nr if nr == crate::crossing::nr::GETTIMEOFDAY.raw() => Family::RealtimeAlias,
        nr if nr == crate::crossing::nr::TIMES.raw() => Family::Times,
        nr if nr == carrick_syscall_abi::nr::SCHED_SETAFFINITY.raw() => {
            Family::Sched(SchedCall::SetAffinity)
        }
        nr if nr == carrick_syscall_abi::nr::SCHED_GETAFFINITY.raw() => {
            Family::Sched(SchedCall::GetAffinity)
        }
        124 => Family::Sched(SchedCall::Yield),
        93 => Family::Lifecycle(LifecycleCall::Exit),
        128 => Family::Signal(crate::signal::SignalCall::RestartSyscall),
        129 => Family::Signal(crate::signal::SignalCall::Kill),
        130 => Family::Signal(crate::signal::SignalCall::Tkill),
        131 => Family::Signal(crate::signal::SignalCall::Tgkill),
        132 => Family::Lifecycle(LifecycleCall::SigAltStack),
        133 => Family::Signal(crate::signal::SignalCall::RtSigsuspend),
        134 => Family::Signal(crate::signal::SignalCall::RtSigaction),
        135 => Family::Lifecycle(LifecycleCall::SigProcMask),
        136 => Family::Signal(crate::signal::SignalCall::RtSigpending),
        137 => Family::Signal(crate::signal::SignalCall::RtSigtimedwait),
        138 => Family::Signal(crate::signal::SignalCall::RtSigqueueinfo),
        139 => Family::Signal(crate::signal::SignalCall::RtSigreturn),
        240 => Family::Signal(crate::signal::SignalCall::RtTgsigqueueinfo),
        99 => Family::Lifecycle(LifecycleCall::SetRobustList),
        178 => Family::Lifecycle(LifecycleCall::GetTid),
        172 => Family::Lifecycle(LifecycleCall::GetPid),
        220 => Family::Lifecycle(LifecycleCall::Clone),
        nr if nr == carrick_syscall_abi::nr::WAIT4.raw() => Family::Lifecycle(LifecycleCall::Wait4),
        nr if nr == carrick_syscall_abi::nr::WAITID.raw() => {
            Family::Lifecycle(LifecycleCall::WaitId)
        }
        nr if nr == carrick_syscall_abi::nr::EXIT_GROUP.raw() => {
            Family::Lifecycle(LifecycleCall::ExitGroup)
        }
        nr if nr == carrick_syscall_abi::nr::SCHED_GET_PRIORITY_MAX.raw() => {
            Family::Sched(SchedCall::GetPriorityMax)
        }
        nr if nr == carrick_syscall_abi::nr::SCHED_GET_PRIORITY_MIN.raw() => {
            Family::Sched(SchedCall::GetPriorityMin)
        }
        nr if nr == carrick_syscall_abi::nr::SCHED_RR_GET_INTERVAL.raw() => {
            Family::Sched(SchedCall::RrGetInterval)
        }
        nr if nr == carrick_syscall_abi::nr::CAPGET.raw() => Family::Identity(IdentityCall::CapGet),
        nr if nr == carrick_syscall_abi::nr::CAPSET.raw() => Family::Identity(IdentityCall::CapSet),
        nr if nr == carrick_syscall_abi::nr::PERSONALITY.raw() => {
            Family::Identity(IdentityCall::Personality)
        }
        nr if nr == carrick_syscall_abi::nr::SET_TID_ADDRESS.raw() => {
            Family::Identity(IdentityCall::SetTidAddress)
        }
        nr if nr == carrick_syscall_abi::nr::GET_ROBUST_LIST.raw() => {
            Family::Identity(IdentityCall::GetRobustList)
        }
        nr if nr == carrick_syscall_abi::nr::SETREGID.raw() => {
            Family::Identity(IdentityCall::SetReGid)
        }
        nr if nr == carrick_syscall_abi::nr::SETGID.raw() => Family::Identity(IdentityCall::SetGid),
        nr if nr == carrick_syscall_abi::nr::SETREUID.raw() => {
            Family::Identity(IdentityCall::SetReUid)
        }
        nr if nr == carrick_syscall_abi::nr::SETUID.raw() => Family::Identity(IdentityCall::SetUid),
        nr if nr == carrick_syscall_abi::nr::SETRESUID.raw() => {
            Family::Identity(IdentityCall::SetResUid)
        }
        nr if nr == carrick_syscall_abi::nr::GETRESUID.raw() => {
            Family::Identity(IdentityCall::GetResUid)
        }
        nr if nr == carrick_syscall_abi::nr::SETRESGID.raw() => {
            Family::Identity(IdentityCall::SetResGid)
        }
        nr if nr == carrick_syscall_abi::nr::GETRESGID.raw() => {
            Family::Identity(IdentityCall::GetResGid)
        }
        nr if nr == carrick_syscall_abi::nr::SETFSUID.raw() => {
            Family::Identity(IdentityCall::SetFsUid)
        }
        nr if nr == carrick_syscall_abi::nr::SETFSGID.raw() => {
            Family::Identity(IdentityCall::SetFsGid)
        }
        nr if nr == carrick_syscall_abi::nr::SETPGID.raw() => {
            Family::Identity(IdentityCall::SetPgid)
        }
        nr if nr == carrick_syscall_abi::nr::GETPGID.raw() => {
            Family::Identity(IdentityCall::GetPgid)
        }
        nr if nr == carrick_syscall_abi::nr::GETSID.raw() => Family::Identity(IdentityCall::GetSid),
        nr if nr == carrick_syscall_abi::nr::SETSID.raw() => Family::Identity(IdentityCall::SetSid),
        nr if nr == carrick_syscall_abi::nr::GETGROUPS.raw() => {
            Family::Identity(IdentityCall::GetGroups)
        }
        nr if nr == carrick_syscall_abi::nr::SETGROUPS.raw() => {
            Family::Identity(IdentityCall::SetGroups)
        }
        nr if nr == carrick_syscall_abi::nr::UNAME.raw() => Family::Sysinfo(SysinfoCall::Uname),
        nr if nr == carrick_syscall_abi::nr::SETHOSTNAME.raw() => {
            Family::Sysinfo(SysinfoCall::SetHostname)
        }
        nr if nr == carrick_syscall_abi::nr::SETDOMAINNAME.raw() => {
            Family::Sysinfo(SysinfoCall::SetDomainname)
        }
        nr if nr == carrick_syscall_abi::nr::GETRLIMIT.raw() => {
            Family::Sysinfo(SysinfoCall::GetRlimit)
        }
        nr if nr == carrick_syscall_abi::nr::SETRLIMIT.raw() => {
            Family::Sysinfo(SysinfoCall::SetRlimit)
        }
        nr if nr == carrick_syscall_abi::nr::GETRUSAGE.raw() => {
            Family::Sysinfo(SysinfoCall::GetRusage)
        }
        nr if nr == carrick_syscall_abi::nr::UMASK.raw() => Family::Sysinfo(SysinfoCall::Umask),
        nr if nr == crate::crossing::nr::GETCWD.raw() => Family::Sysinfo(SysinfoCall::Getcwd),
        nr if nr == carrick_syscall_abi::nr::PRCTL.raw() => Family::Identity(IdentityCall::Prctl),
        nr if nr == carrick_syscall_abi::nr::GETPPID.raw() => {
            Family::Identity(IdentityCall::GetPpid)
        }
        nr if nr == carrick_syscall_abi::nr::GETUID.raw() => Family::Identity(IdentityCall::GetUid),
        nr if nr == carrick_syscall_abi::nr::GETEUID.raw() => {
            Family::Identity(IdentityCall::GetEuid)
        }
        nr if nr == carrick_syscall_abi::nr::GETGID.raw() => Family::Identity(IdentityCall::GetGid),
        nr if nr == carrick_syscall_abi::nr::GETEGID.raw() => {
            Family::Identity(IdentityCall::GetEgid)
        }
        nr if nr == carrick_syscall_abi::nr::SYSINFO.raw() => Family::Sysinfo(SysinfoCall::Sysinfo),
        nr if nr == carrick_syscall_abi::nr::PRLIMIT64.raw() => {
            Family::Sysinfo(SysinfoCall::Prlimit64)
        }
        nr if allocator_control != u64::MAX && nr == allocator_control => Family::AllocatorControl,
        _ => Family::Unported,
    }
}

/// Route one x86_64 Linux canonical ordinal.
pub const fn route_x86(ordinal: u64, allocator_control: u64) -> Family {
    match ordinal {
        carrick_syscall_abi::CARRICK_PRIVATE_X86_TIME => Family::RealtimeAlias,
        carrick_syscall_abi::CARRICK_PRIVATE_X86_ALARM => Family::Signal(
            crate::signal::SignalCall::Itimer(crate::itimer::ItimerCall::Alarm),
        ),
        carrick_syscall_abi::CARRICK_PRIVATE_X86_PAUSE => {
            Family::Signal(crate::signal::SignalCall::Pause)
        }
        nr if nr == carrick_syscall_abi::nr::MSGGET.raw() => Family::Ipc(IpcCall::MsgGet),
        nr if nr == carrick_syscall_abi::nr::MSGCTL.raw() => Family::Ipc(IpcCall::MsgCtl),
        nr if nr == carrick_syscall_abi::nr::MSGRCV.raw() => Family::Ipc(IpcCall::MsgRcv),
        nr if nr == carrick_syscall_abi::nr::MSGSND.raw() => Family::Ipc(IpcCall::Msgsnd),
        nr if nr == carrick_syscall_abi::nr::SEMGET.raw() => Family::Ipc(IpcCall::SemGet),
        nr if nr == carrick_syscall_abi::nr::SEMCTL.raw() => Family::Ipc(IpcCall::SemCtl),
        nr if nr == carrick_syscall_abi::nr::SEMTIMEDOP.raw() => Family::Ipc(IpcCall::SemTimedOp),
        nr if nr == carrick_syscall_abi::nr::SEMOP.raw() => Family::Ipc(IpcCall::SemOp),
        221 | 281 => Family::NativeService,
        _ => route_shared(ordinal, allocator_control),
    }
}

/// The owner of a syscall, independent of whether the caller is the root or a
/// forked task. This classifies service, not the availability of today's venue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceOwner {
    Ring(Family),
    Crossing(OperandSpec),
    /// Temporary host implementation owed to the ring.
    RingOwed(OperandSpec),
    CountedEnosys,
}

/// Identity of the crossing whose operands must be supplied by #1396.
/// This is deliberately not a memory layout, staging permit or access authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperandSpec {
    pub crossing: crate::crossing::AllowedHostCrossing,
}

/// Where a crossing names the open descriptor it uses, and how a host object
/// bound to that descriptor crosses. The shared fd-operand resolver keys on
/// this, so enabling a crossing for an ISA is a table flip, not per-call code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdOperand {
    /// The crossing names no open descriptor (paths, time, entropy, memory,
    /// exit, socket creation).
    None,
    /// Argument `index` names an open descriptor. A host object under
    /// another number crosses with that argument rewritten to its host fd.
    Fd { index: u8 },
    /// `write(fd, buf, count)`: a host object under another number crosses
    /// as a host-object write the carrier authenticates.
    ObjectWrite,
    /// Argument `index` is a dirfd, consulted only for a relative path and
    /// resolved by the path's owner (`AT_FDCWD` is no descriptor).
    DirFd { index: u8 },
    /// More than one descriptor, or a descriptor range: no transport yet.
    /// The resolver refuses it in ring rather than cross unresolved numbers.
    Unresolved,
}

/// The fd-operand resolver's verdict before the crossing table runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostCrossingPreflight {
    /// The operands may cross; the crossing table decides.
    Proceed,
    /// No open descriptor: answered with EBADF.
    BadFd,
    /// The operand is the ring's object (or has no transport): never
    /// forwarded, answered with a counted ENOSYS in ring.
    RefusedInRing,
}

impl OperandSpec {
    /// The descriptor operand of this crossing, exhaustive by design: a new
    /// crossing must state it before any ISA can enable it.
    pub const fn fd_operand(self) -> FdOperand {
        use crate::crossing::AllowedHostCrossing as C;
        match self.crossing {
            C::Write => FdOperand::ObjectWrite,
            C::Fsetxattr
            | C::Fgetxattr
            | C::Flistxattr
            | C::Fremovexattr
            | C::Ioctl
            | C::Flock
            | C::Fstatfs
            | C::Ftruncate
            | C::Fallocate
            | C::Fchdir
            | C::Fchmod
            | C::Fchown
            | C::Getdents64
            | C::Lseek
            | C::Read
            | C::Readv
            | C::Writev
            | C::Pread64
            | C::Pwrite64
            | C::Preadv
            | C::Pwritev
            | C::Vmsplice
            | C::Fstat
            | C::Fsync
            | C::Fdatasync
            | C::SyncFileRange
            | C::Syncfs
            | C::Preadv2
            | C::Pwritev2
            | C::Bind
            | C::Listen
            | C::Accept
            | C::Connect
            | C::Getsockname
            | C::Getpeername
            | C::Sendto
            | C::Recvfrom
            | C::Setsockopt
            | C::Getsockopt
            | C::Shutdown
            | C::Sendmsg
            | C::Recvmsg
            | C::Accept4
            | C::Recvmmsg
            | C::Sendmmsg
            | C::EpollCtl
            | C::EpollPwait
            | C::EpollPwait2
            | C::Dup
            | C::Dup3
            | C::Fcntl
            | C::Close
            | C::TimerfdSettime
            | C::TimerfdGettime
            | C::Readahead
            | C::Fadvise64 => FdOperand::Fd { index: 0 },
            C::Mknodat
            | C::Mkdirat
            | C::Unlinkat
            | C::Linkat
            | C::Renameat
            | C::Faccessat
            | C::Fchmodat
            | C::Fchownat
            | C::Openat
            | C::Readlinkat
            | C::Newfstatat
            | C::Utimensat
            | C::Renameat2
            | C::Statx
            | C::Openat2
            | C::Faccessat2
            | C::Fchmodat2
            | C::Execveat => FdOperand::DirFd { index: 0 },
            C::Symlinkat => FdOperand::DirFd { index: 1 },
            C::Sendfile
            | C::Splice
            | C::Tee
            | C::CopyFileRange
            | C::Pselect6
            | C::CloseRange
            | C::Signalfd4 => FdOperand::Unresolved,
            C::Setxattr
            | C::Lsetxattr
            | C::Getxattr
            | C::Lgetxattr
            | C::Listxattr
            | C::Llistxattr
            | C::Removexattr
            | C::Lremovexattr
            | C::Getcwd
            | C::Statfs
            | C::Truncate
            | C::Chdir
            | C::Chroot
            | C::Sync
            | C::Execve
            | C::Msync
            | C::Mlock
            | C::Munlock
            | C::Mincore
            | C::Madvise
            | C::Mlock2
            | C::Socket
            | C::Socketpair
            | C::Nanosleep
            | C::ClockGettime
            | C::ClockGetres
            | C::ClockNanosleep
            | C::Times
            | C::Gettimeofday
            | C::Getrandom
            | C::InotifyInit1
            | C::TimerfdCreate
            | C::Mlockall
            | C::Munlockall
            | C::Exit
            | C::ExitGroup => FdOperand::None,
        }
    }
}

/// Where a crossing writes its result into guest memory, so the ring can
/// make the destination writable before the effect. A host crossing copies
/// out through the venue, which cannot supply a page: an untouched or
/// copy-on-write destination would answer EFAULT where Linux succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputOperand {
    /// No output declared. The ABI census counts missing output-writing
    /// arguments, including calls whose existing venue stages their output.
    None,
    /// A fixed-size record at argument `ptr`.
    Record { ptr: u8, bytes: u64 },
    /// Several optional fixed-size ABI records, prepared in argument order.
    Records(&'static [(u8, u64)]),
    /// At most the count in argument `len`, at argument `ptr`, and never more
    /// than `max` bytes (the longest result the call can produce). The result
    /// length is not known before the effect, so the ring prepares every page
    /// of the bound, as far as the owner can supply them.
    Buffer { ptr: u8, len: u8, max: u64 },
    /// An epoll event array with a signed int count and ISA-specific stride.
    EpollEvents { ptr: u8, count: u8 },
    /// The calling ISA's struct stat record, including private x86 aliases.
    StatRecord { ptr: u8 },
    /// clock_nanosleep writes a remainder only for relative sleeps.
    RelativeSleepRemainder { ptr: u8, flags: u8 },
}

/// `PATH_MAX`: the longest path `getcwd` and `readlinkat` produce.
const OUTPUT_PATH_MAX: u64 = 4096;
/// `XATTR_SIZE_MAX` and `XATTR_LIST_MAX`: the longest xattr value or name list.
const OUTPUT_XATTR_MAX: u64 = 65536;

impl OperandSpec {
    /// The second `(dirfd, path)` pair of a crossing that names two, as the
    /// index of its dirfd (the path follows it).
    pub const fn second_dirfd(self) -> Option<u8> {
        use crate::crossing::AllowedHostCrossing as C;
        match self.crossing {
            C::Linkat | C::Renameat | C::Renameat2 => Some(2),
            _ => None,
        }
    }

    /// The guest output of this crossing. A crossing that writes guest memory
    /// must be declared here before an ISA flips it (the x86 table test
    /// names every flipped crossing without one).
    pub const fn output_operand(self) -> OutputOperand {
        use crate::crossing::AllowedHostCrossing as C;
        match self.crossing {
            C::Read | C::Pread64 | C::Getdents64 => OutputOperand::Buffer {
                ptr: 1,
                len: 2,
                max: u64::MAX,
            },
            C::Fstat => OutputOperand::StatRecord { ptr: 1 },
            C::Newfstatat => OutputOperand::StatRecord { ptr: 2 },
            C::Sendfile => OutputOperand::Records(&[(2, 8)]),
            C::TimerfdSettime => OutputOperand::Records(&[(3, 32)]),
            C::TimerfdGettime => OutputOperand::Record { ptr: 1, bytes: 32 },
            C::ClockGetres | C::Nanosleep => OutputOperand::Records(&[(1, 16)]),
            C::ClockNanosleep => OutputOperand::RelativeSleepRemainder { ptr: 3, flags: 1 },
            C::Times => OutputOperand::Records(&[(0, 32)]),
            C::Socketpair => OutputOperand::Record { ptr: 3, bytes: 8 },
            C::Getrandom => OutputOperand::Buffer {
                ptr: 0,
                len: 1,
                max: u64::MAX,
            },
            C::Statx => OutputOperand::Record {
                ptr: 4,
                bytes: core::mem::size_of::<carrick_syscall_abi::LinuxStatx>() as u64,
            },
            C::CopyFileRange => OutputOperand::Records(&[(1, 8), (3, 8)]),
            C::EpollPwait | C::EpollPwait2 => OutputOperand::EpollEvents { ptr: 1, count: 2 },
            C::Gettimeofday => OutputOperand::Records(&[(0, 16), (1, 8)]),
            C::Getcwd => OutputOperand::Buffer {
                ptr: 0,
                len: 1,
                max: OUTPUT_PATH_MAX,
            },
            C::Statfs | C::Fstatfs => OutputOperand::Record { ptr: 1, bytes: 120 },
            C::Readlinkat => OutputOperand::Buffer {
                ptr: 2,
                len: 3,
                max: OUTPUT_PATH_MAX,
            },
            C::Getxattr | C::Lgetxattr | C::Fgetxattr => OutputOperand::Buffer {
                ptr: 2,
                len: 3,
                max: OUTPUT_XATTR_MAX,
            },
            C::Listxattr | C::Llistxattr | C::Flistxattr => OutputOperand::Buffer {
                ptr: 1,
                len: 2,
                max: OUTPUT_XATTR_MAX,
            },
            C::Setxattr
            | C::Lsetxattr
            | C::Fsetxattr
            | C::Removexattr
            | C::Lremovexattr
            | C::Fremovexattr
            | C::Ioctl
            | C::Flock
            | C::Mknodat
            | C::Mkdirat
            | C::Unlinkat
            | C::Symlinkat
            | C::Linkat
            | C::Renameat
            | C::Truncate
            | C::Ftruncate
            | C::Fallocate
            | C::Faccessat
            | C::Chdir
            | C::Fchdir
            | C::Chroot
            | C::Fchmod
            | C::Fchmodat
            | C::Fchownat
            | C::Fchown
            | C::Openat
            | C::Lseek
            | C::Write
            | C::Readv
            | C::Writev
            | C::Pwrite64
            | C::Preadv
            | C::Pwritev
            | C::Pselect6
            | C::Vmsplice
            | C::Splice
            | C::Tee
            | C::Sync
            | C::Fsync
            | C::Fdatasync
            | C::SyncFileRange
            | C::Utimensat
            | C::Execve
            | C::Msync
            | C::Mlock
            | C::Munlock
            | C::Mincore
            | C::Madvise
            | C::Syncfs
            | C::Renameat2
            | C::Mlock2
            | C::Preadv2
            | C::Pwritev2
            | C::Openat2
            | C::Faccessat2
            | C::Fchmodat2
            | C::Socket
            | C::Bind
            | C::Listen
            | C::Accept
            | C::Connect
            | C::Getsockname
            | C::Getpeername
            | C::Sendto
            | C::Recvfrom
            | C::Setsockopt
            | C::Getsockopt
            | C::Shutdown
            | C::Sendmsg
            | C::Recvmsg
            | C::Accept4
            | C::Recvmmsg
            | C::Sendmmsg
            | C::ClockGettime
            | C::EpollCtl
            | C::Dup
            | C::Dup3
            | C::Fcntl
            | C::InotifyInit1
            | C::Close
            | C::Signalfd4
            | C::TimerfdCreate
            | C::CloseRange
            | C::Readahead
            | C::Fadvise64
            | C::Execveat
            | C::Mlockall
            | C::Munlockall
            | C::Exit
            | C::ExitGroup => OutputOperand::None,
        }
    }

    /// All direct output ranges, in declaration order. Optional records with
    /// a null pointer are absent. This iterator allocates no guest-stack array.
    pub fn output_ranges(
        self,
        args: &[u64; 6],
        isa: carrick_guest_arch::GuestIsa,
    ) -> impl Iterator<Item = (u64, u64)> + '_ {
        let direct = match self.output_operand() {
            OutputOperand::Record { ptr, bytes } => Some((args[ptr as usize], bytes)),
            OutputOperand::Buffer { ptr, len, max } => {
                Some((args[ptr as usize], args[len as usize].min(max)))
            }
            OutputOperand::StatRecord { ptr } => Some((
                args[ptr as usize],
                match isa {
                    carrick_guest_arch::GuestIsa::Aarch64 => {
                        core::mem::size_of::<carrick_syscall_abi::LinuxStat>() as u64
                    }
                    carrick_guest_arch::GuestIsa::X86_64 => {
                        core::mem::size_of::<carrick_syscall_abi::LinuxX8664Stat>() as u64
                    }
                },
            )),
            OutputOperand::RelativeSleepRemainder { ptr, flags } => {
                let address = args[ptr as usize];
                (args[flags as usize] & carrick_syscall_abi::LINUX_TIMER_ABSTIME == 0
                    && address != 0)
                    .then_some((address, 16))
            }
            OutputOperand::EpollEvents { ptr, count } => {
                let stride = match isa {
                    carrick_guest_arch::GuestIsa::Aarch64 => {
                        carrick_syscall_abi::LINUX_AARCH64_EPOLL_EVENT_BYTES
                    }
                    carrick_guest_arch::GuestIsa::X86_64 => {
                        carrick_syscall_abi::LINUX_X8664_EPOLL_EVENT_BYTES
                    }
                };
                let count = args[count as usize] as i32;
                // epoll rejects nonpositive counts and counts exceeding the
                // signed-int byte limit. Do not prepare invalid requests.
                (count > 0 && count as u64 <= i32::MAX as u64 / stride)
                    .then_some((args[ptr as usize], (count.max(0) as u64) * stride))
            }
            OutputOperand::None | OutputOperand::Records(_) => None,
        };
        let records = match self.output_operand() {
            OutputOperand::Records(records) => records,
            _ => &[],
        };
        direct
            .into_iter()
            .chain(records.iter().filter_map(|&(ptr, bytes)| {
                let address = args[ptr as usize];
                (address != 0).then_some((address, bytes))
            }))
            .filter(|&(_, bytes)| bytes != 0)
    }

    /// The first direct output range. Preparation must use `output_ranges`
    /// to cover every operand of a multi-output crossing.
    #[cfg(test)]
    pub(crate) fn output_range(self, args: &[u64; 6]) -> Option<(u64, u64)> {
        self.output_ranges(args, carrick_guest_arch::GuestIsa::Aarch64)
            .next()
    }
}

impl ServiceOwner {
    /// Preserve the existing family fallback path. Crossing permission is still
    /// evaluated separately on a decline, including terminal carrier handbacks.
    pub const fn family_for_venue(
        self,
        isa: carrick_guest_arch::GuestIsa,
        ordinal: CanonicalNr,
        allocator_control: u64,
        descriptor_available: bool,
        poll_available: bool,
    ) -> Family {
        match self {
            Self::Ring(Family::Descriptor) if descriptor_available => Family::Descriptor,
            Self::Ring(Family::Poll)
                if ordinal.raw() == carrick_syscall_abi::nr::PPOLL.raw()
                    || select_ordinal(ordinal) =>
            {
                if poll_available {
                    Family::Poll
                } else {
                    Family::Unported
                }
            }
            // Keep today's ISA wiring, including an explicitly enabled
            // diagnostic control colliding with a Linux ordinal. Availability
            // cannot select another service owner or widen crossing policy.
            Self::Ring(_) => match self.wiring(isa, ordinal, allocator_control) {
                WiredService::Wired(family) => family,
                WiredService::MissingRingFamily(_) | WiredService::Unrouted => Family::Unported,
            },
            Self::Crossing(_) | Self::RingOwed(_) | Self::CountedEnosys => Family::Unported,
        }
    }
}

/// Canonical twin used only for ownership, never to rewrite ABI operands.
pub const fn owner_ordinal(ordinal: CanonicalNr) -> CanonicalNr {
    use crate::crossing::nr;
    use carrick_syscall_abi::{
        CARRICK_PRIVATE_X86_ALARM, CARRICK_PRIVATE_X86_DUP2, CARRICK_PRIVATE_X86_EPOLL_CREATE,
        CARRICK_PRIVATE_X86_FSTAT, CARRICK_PRIVATE_X86_LSTAT, CARRICK_PRIVATE_X86_NEWFSTATAT,
        CARRICK_PRIVATE_X86_PAUSE, CARRICK_PRIVATE_X86_POLL, CARRICK_PRIVATE_X86_SELECT,
        CARRICK_PRIVATE_X86_STAT, CARRICK_PRIVATE_X86_TIME,
    };
    match ordinal.raw() {
        CARRICK_PRIVATE_X86_STAT | CARRICK_PRIVATE_X86_LSTAT | CARRICK_PRIVATE_X86_NEWFSTATAT => {
            nr::NEWFSTATAT
        }
        CARRICK_PRIVATE_X86_FSTAT => nr::FSTAT,
        CARRICK_PRIVATE_X86_POLL => nr::PPOLL,
        CARRICK_PRIVATE_X86_SELECT => nr::PSELECT6,
        CARRICK_PRIVATE_X86_EPOLL_CREATE => nr::EPOLL_CREATE1,
        CARRICK_PRIVATE_X86_ALARM => carrick_syscall_abi::nr::SETITIMER,
        CARRICK_PRIVATE_X86_PAUSE => carrick_syscall_abi::nr::RT_SIGSUSPEND,
        CARRICK_PRIVATE_X86_TIME => nr::GETTIMEOFDAY,
        CARRICK_PRIVATE_X86_DUP2 => nr::DUP3,
        _ => ordinal,
    }
}

/// The two select entry layouts share readiness ownership.
pub const fn select_ordinal(ordinal: CanonicalNr) -> bool {
    owner_ordinal(ordinal).raw() == crate::crossing::nr::PSELECT6.raw()
}

/// Descriptor ownership is shared by classification and venue admission.
pub const fn descriptor_ordinal(ordinal: CanonicalNr) -> bool {
    use crate::crossing::nr;
    matches!(
        owner_ordinal(ordinal),
        nr::DUP
            | nr::DUP3
            | nr::FCNTL
            | nr::FLOCK
            | nr::FSTAT
            | nr::NEWFSTATAT
            | nr::IOCTL
            | nr::LSEEK
            | nr::CLOSE
            | nr::CLOSE_RANGE
            | nr::EPOLL_CREATE1
            | nr::EPOLL_CTL
            | nr::PIPE2
            | nr::EVENTFD2
            | nr::SOCKETPAIR
    ) || stream_socket_ordinal(ordinal)
}

/// The socket calls a ring stream pair's end answers in ring (#2361): its
/// metadata, shutdown and options, and an explicit refusal for what a
/// connected pair cannot do or the ring does not carry yet. The ring
/// serves them only on a ring stream end; any other descriptor keeps its
/// crossing.
pub const fn stream_socket_ordinal(ordinal: CanonicalNr) -> bool {
    use crate::crossing::nr;
    matches!(
        owner_ordinal(ordinal),
        nr::BIND
            | nr::LISTEN
            | nr::ACCEPT
            | nr::ACCEPT4
            | nr::CONNECT
            | nr::GETSOCKNAME
            | nr::GETPEERNAME
            | nr::SETSOCKOPT
            | nr::GETSOCKOPT
            | nr::SHUTDOWN
            | nr::SENDMSG
            | nr::RECVMSG
            | nr::SENDMMSG
            | nr::RECVMMSG
    )
}

/// Retirement ceiling, checked against the PR base by authority-debt.
pub const ISA_WIRING_GAP_CEILING: usize = 8;

/// Today's ISA wiring, explicit even when the shared owner owes a ring family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WiredService {
    Wired(Family),
    MissingRingFamily(Family),
    Unrouted,
}

impl ServiceOwner {
    pub const fn wiring(
        self,
        isa: carrick_guest_arch::GuestIsa,
        ordinal: CanonicalNr,
        allocator_control: u64,
    ) -> WiredService {
        let family = match isa {
            carrick_guest_arch::GuestIsa::Aarch64 => {
                route_aarch64(ordinal.raw(), allocator_control)
            }
            carrick_guest_arch::GuestIsa::X86_64 => route_x86(ordinal.raw(), allocator_control),
        };
        if !matches!(family, Family::Unported) {
            WiredService::Wired(family)
        } else if let Self::Ring(expected) = self {
            if matches!(expected, Family::Descriptor | Family::Poll) {
                WiredService::Unrouted
            } else {
                WiredService::MissingRingFamily(expected)
            }
        } else {
            WiredService::Unrouted
        }
    }
}

/// Derive ownership from the existing family and crossing declarations. Neither
/// caller identity nor implementation availability is an input. Canonical
/// identities have one owner, even where one ISA has not wired its family yet.
pub const fn service_owner(ordinal: CanonicalNr, allocator_control: u64) -> ServiceOwner {
    let original = ordinal;
    let ordinal = owner_ordinal(ordinal);
    if descriptor_ordinal(ordinal) {
        return ServiceOwner::Ring(Family::Descriptor);
    }
    if original.raw() != ordinal.raw() && allocator_control == original.raw() {
        return ServiceOwner::Ring(Family::AllocatorControl);
    }
    if ordinal.raw() == carrick_syscall_abi::nr::PPOLL.raw() || select_ordinal(ordinal) {
        return ServiceOwner::Ring(Family::Poll);
    }
    let arm = route_aarch64(ordinal.raw(), allocator_control);
    let family = if matches!(arm, Family::Unported) {
        route_x86(ordinal.raw(), allocator_control)
    } else {
        arm
    };
    // Exhaustive by design: a new family must participate in owner review.
    match family {
        Family::Anonymous(_)
        | Family::Read
        | Family::Write
        | Family::EpollWait
        | Family::Lifecycle(_)
        | Family::Sched(_)
        | Family::Signal(_)
        | Family::Sleep(_)
        | Family::ClockGetres
        | Family::ClockGettime
        | Family::RealtimeAlias
        | Family::Times
        | Family::Futex
        | Family::InotifyAdd
        | Family::InotifyRemove
        | Family::FileSeek
        | Family::FilePositioned
        | Family::AllocatorControl
        | Family::SignalReturn
        | Family::Poll
        | Family::Descriptor
        | Family::Identity(_)
        | Family::Sysinfo(_)
        | Family::Ipc(_)
        | Family::NativeService
        | Family::NativeHostFile => ServiceOwner::Ring(family),
        Family::Unported => {
            match crate::crossing::AllowedHostCrossing::from_canonical_aarch64(ordinal) {
                Some(crossing) => match crossing.kind() {
                    Some(crate::crossing::HostCrossingKind::Temporary) => {
                        ServiceOwner::RingOwed(crossing.operand_spec())
                    }
                    Some(
                        crate::crossing::HostCrossingKind::Permanent
                        | crate::crossing::HostCrossingKind::Terminal,
                    ) => ServiceOwner::Crossing(crossing.operand_spec()),
                    None => ServiceOwner::CountedEnosys,
                },
                None => ServiceOwner::CountedEnosys,
            }
        }
    }
}

/// Who completes a call the ring answered (#4340).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallCompleter {
    /// The ring owns the thread: its answer is the call's completion, and the
    /// guest resumes. A crossing would carry no result for a host to publish.
    Ring,
    /// A host task completes the thread's calls and publishes their return
    /// events. The result crosses the completed boundary first. This is
    /// completion work, never permission to replay the call.
    HostTask,
}

/// Return transport selected by the Linux completion owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionRoute {
    HostCustody,
    NativeService,
    Served,
    WithWork,
    Suspended,
    Forward,
    InvalidCompletion,
}

/// Linux return-work ordering, shared by common entry and pending families.
pub fn completion_route(completion: FamilyCompletion, pending: bool) -> CompletionRoute {
    match completion {
        FamilyCompletion::HostCustody => CompletionRoute::HostCustody,
        FamilyCompletion::NativeService | FamilyCompletion::NativeHostFile => {
            CompletionRoute::NativeService
        }
        FamilyCompletion::Complete(_)
        | FamilyCompletion::Switched(_)
        | FamilyCompletion::FrameRestored
            if pending =>
        {
            CompletionRoute::WithWork
        }
        FamilyCompletion::FrameRestored
        | FamilyCompletion::Complete(_)
        | FamilyCompletion::AccountedComplete(_)
        | FamilyCompletion::Switched(_)
        | FamilyCompletion::AccountedSwitched(_) => CompletionRoute::Served,
        FamilyCompletion::CompleteWithWork(_)
        | FamilyCompletion::SwitchedWithWork(_)
        | FamilyCompletion::CommitOwed(_) => CompletionRoute::WithWork,
        FamilyCompletion::Suspended | FamilyCompletion::AccountedSuspended => {
            CompletionRoute::Suspended
        }
        FamilyCompletion::Forward
        | FamilyCompletion::Handback
        | FamilyCompletion::AccountedForward => CompletionRoute::Forward,
    }
}

// The retained allocator-test transport previously runs without a loaded task.
// It is an explicitly enabled diagnostic, never a guest Linux admission and
// never a fabricated task/MM identity. Its routing still has this one owner.
enum CompletionAuthority<'a, C: EntryContext> {
    Entry(carrick_core_abi::EntryCompletion<'a, C>),
    BornInZone(carrick_core_abi::BornEntryCompletion<'a, C>),
    AllocatorDiagnostic,
}

/// Whether a declined call has an in-ring owner. ARM admits unported
/// crossings; x86 admits every forwarding completion through its
/// eight-crossing set.
///
/// `FamilyFallback`: the call has a ring owner. Under owed host work its
/// decline only means "not now", so `finish` settles the work and reruns
/// the call in ring. The host may hold none of the state the call names: a
/// signal (#4078), an exit (#2941), a clone (#4142) and a wait were each
/// answered wrongly by a host replay.
///
/// `Unported`: no ring owner answered, so rerunning can't find one. The host
/// is the call's only server, and the crossing table decides.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardReason {
    Unported,
    FamilyFallback,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReturnVenue {
    Native,
    InZone,
}

struct FamilyRun {
    return_venue: ReturnVenue,
    forward_reason: ForwardReason,
    completion: FamilyCompletion,
    returned: Option<(SyscallResult, u64)>,
}
impl From<FamilyCompletion> for FamilyRun {
    fn from(completion: FamilyCompletion) -> Self {
        Self {
            return_venue: ReturnVenue::Native,
            completion,
            returned: None,
            forward_reason: ForwardReason::FamilyFallback,
        }
    }
}

fn finish<'a, C: EntryContext + 'a>(
    ordinal: u64,
    original_argument0: u64,
    run: FamilyRun,
    pending: &mut dyn PendingFamilies<'a, C>,
    authority: CompletionAuthority<'a, C>,
) -> CompletionRoute {
    let result = run.completion;
    let transfers = matches!(
        result,
        FamilyCompletion::Suspended
            | FamilyCompletion::AccountedSuspended
            | FamilyCompletion::Switched(_)
            | FamilyCompletion::SwitchedWithWork(_)
            | FamilyCompletion::AccountedSwitched(_)
    );
    let authenticated = match authority {
        CompletionAuthority::Entry(token) if transfers => pending
            .take_handoff_receipt()
            .is_some_and(|receipt| carrick_core::entry::handoff(token, receipt).is_ok()),
        CompletionAuthority::BornInZone(token) if transfers => {
            pending.take_handoff_receipt().is_some_and(|receipt| {
                carrick_core::entry::handoff_born_in_zone(token, receipt).is_ok()
            })
        }
        CompletionAuthority::Entry(token) => pending.binding().is_some_and(|live| {
            carrick_core::entry::complete(token, live, pending.record_source()).is_ok()
        }),
        CompletionAuthority::BornInZone(token) => pending
            .binding()
            .zip(pending.record_source())
            .is_some_and(|(live, source)| {
                carrick_core::entry::complete_born_in_zone(token, live, source).is_ok()
            }),
        CompletionAuthority::AllocatorDiagnostic => true,
    };
    if !authenticated {
        return CompletionRoute::InvalidCompletion;
    }
    if let Some((value, original)) = run.returned {
        pending.install_result(value);
        if let Some(task) = pending.task_state() {
            task.orig_arg0
                .store(original, core::sync::atomic::Ordering::Relaxed);
        }
    }
    // Every ring-owned call declined under owed host work takes this one way
    // out: settle the work, then rerun the call in ring.
    if result == FamilyCompletion::Forward
        && run.forward_reason == ForwardReason::FamilyFallback
        && pending.owed_return_work()
        && rerun_declined_for_work(true, original_argument0, pending)
    {
        return CompletionRoute::WithWork;
    }
    if (result == FamilyCompletion::Forward && run.forward_reason == ForwardReason::Unported)
        || (pending.crossing_set() == crate::crossing::HostCrossingSet::X86
            && matches!(
                result,
                FamilyCompletion::Forward
                    | FamilyCompletion::AccountedForward
                    | FamilyCompletion::Handback
            ))
    {
        // Only an unserved, effect-free decline is staged: Handback retains
        // its operation and AccountedForward has already run its family.
        if result == FamilyCompletion::Forward && pending.stage_native_host_file() {
            // A stage with no host request leaves the call with its ring
            // owner. Declined for owed work, that owner has not answered
            // yet (an empty poll set, #2791): rerun, never a counted ENOSYS.
            if pending.staged_for_ring_owner()
                && rerun_declined_for_work(true, original_argument0, pending)
            {
                return CompletionRoute::WithWork;
            }
            // Staged readlink owns its service and copyout. Only an actual
            // host syscall replay belongs in its forward census.
            if ordinal == crate::crossing::nr::READLINKAT.raw() {
                return completion_route(FamilyCompletion::NativeHostFile, false);
            }
            pending.record_forwarded(ordinal);
            return CompletionRoute::Forward;
        }
        if let Some(route) = preflight_host_crossing(
            ordinal,
            result == FamilyCompletion::Forward,
            original_argument0,
            pending,
        ) {
            return route;
        }
        let canonical = carrick_syscall_abi::CanonicalNr::new(ordinal);
        let crossing_set = pending.crossing_set();
        let ring_first_strict = pending.ring_first_strict();
        if ring_first_strict
            && !crossing_set.is_allowed(canonical)
            && rerun_declined_for_work(
                result == FamilyCompletion::Forward,
                original_argument0,
                pending,
            )
        {
            return CompletionRoute::WithWork;
        }
        let decision = crate::crossing::evaluate_host_crossing(
            crossing_set,
            ring_first_strict,
            Some(canonical),
            pending.native_number(),
            None,
            |ret| pending.install_result(ret),
        );
        if decision == crate::crossing::HostCrossingDecision::Refused {
            pending.record_refusal(
                pending
                    .crossing_set()
                    .refusal_bucket(pending.native_number()),
            );
            if pending.host_work() || pending.returned_call_completer() == CallCompleter::HostTask {
                if let Some(task) = pending.task_state() {
                    task.orig_arg0
                        .store(original_argument0, core::sync::atomic::Ordering::Relaxed);
                }
                pending.publish_work(false);
                return CompletionRoute::WithWork;
            }
            return CompletionRoute::Served;
        }
    }
    // Only an effect-free strict ARM decline can use the host replay boundary:
    // a call with no ring owner, or one its owner declined with nothing owed
    // but a preemption kick. The host is the server of both.
    // Handback retains its operation; AccountedForward has already run its
    // family. The x86 WORK_PORT has no replay transport.
    let replay = pending.ring_first_strict()
        && pending.host_work()
        && pending.crossing_set() == crate::crossing::HostCrossingSet::Aarch64
        && result == FamilyCompletion::Forward;
    let route = if replay
        || (run.returned.is_some()
            && run.return_venue == ReturnVenue::Native
            && pending.returned_call_completer() == CallCompleter::HostTask)
    {
        CompletionRoute::WithWork
    } else {
        completion_route(result, pending.host_work())
    };
    match result {
        FamilyCompletion::AccountedComplete(_)
        | FamilyCompletion::AccountedSwitched(_)
        | FamilyCompletion::AccountedForward
        | FamilyCompletion::AccountedSuspended => {}
        FamilyCompletion::NativeService
        | FamilyCompletion::Forward
        | FamilyCompletion::Handback => pending.record_forwarded(ordinal),
        _ => pending.record_served(ordinal),
    }
    if route == CompletionRoute::WithWork {
        if replay {
            pending.publish_forward_work(original_argument0);
        } else {
            pending.publish_work(matches!(result, FamilyCompletion::CommitOwed(_)));
        }
    }
    route
}

/// An effect-free decline under owed host work is "not now", never a refusal:
/// the gate may have declined the call for that work alone. Where the ring
/// would answer ENOSYS, a venue that can rewind the unchanged call does so,
/// and its work boundary settles the work first; only the rerun's answer is
/// the call's result (#2731). `true`: the call was rewound and the boundary
/// published.
fn rerun_declined_for_work<'a, C: EntryContext + 'a>(
    effect_free_decline: bool,
    original_argument0: u64,
    pending: &mut dyn PendingFamilies<'a, C>,
) -> bool {
    if !effect_free_decline
        || !pending.owed_return_work()
        || !pending.rerun_after_owed_work(original_argument0)
    {
        return false;
    }
    pending.publish_rerun_work(original_argument0);
    true
}

/// Settle a crossing whose descriptor operand the venue answered before the
/// crossing table: `None` lets the table decide. An in-ring refusal is
/// counted in the same bucket as a table refusal.
fn preflight_host_crossing<'a, C: EntryContext + 'a>(
    ordinal: u64,
    effect_free_decline: bool,
    original_argument0: u64,
    pending: &mut dyn PendingFamilies<'a, C>,
) -> Option<CompletionRoute> {
    match pending.preflight_host_crossing(ordinal) {
        HostCrossingPreflight::Proceed => None,
        HostCrossingPreflight::BadFd => {
            pending.install_result(SyscallResult::from_errno(carrick_syscall_abi::LINUX_EBADF));
            Some(CompletionRoute::Served)
        }
        HostCrossingPreflight::RefusedInRing
            if rerun_declined_for_work(effect_free_decline, original_argument0, pending) =>
        {
            Some(CompletionRoute::WithWork)
        }
        HostCrossingPreflight::RefusedInRing => {
            pending.install_result(SyscallResult::from_errno(carrick_syscall_abi::LINUX_ENOSYS));
            pending.record_refusal(
                pending
                    .crossing_set()
                    .refusal_bucket(pending.native_number()),
            );
            Some(CompletionRoute::Served)
        }
    }
}

/// One routing and completion owner. A retained IPC operation is offered to
/// its family before any fresh descriptor lookup, even with return work pending.
pub fn dispatch<'a, C: EntryContext + 'a>(
    ordinal: u64,
    control: u64,
    pending: &mut dyn PendingFamilies<'a, C>,
) -> CompletionRoute {
    let original_argument0 = pending.original_argument0();
    let owner = service_owner(CanonicalNr::new(ordinal), control);
    // Implementation availability is retained compatibility debt, separate from
    // the owner. In particular the root and child may have different fd venues.
    let family = owner.family_for_venue(
        pending.guest_isa(),
        CanonicalNr::new(ordinal),
        control,
        pending.may_serve_descriptor(),
        pending.may_serve_poll(),
    );
    let completion = pending.binding().and_then(|binding| {
        if let Some(token) = carrick_core::entry::admit(binding, pending.record_source()) {
            Some(CompletionAuthority::Entry(token))
        } else {
            pending
                .record_source()
                .and_then(|source| carrick_core::entry::admit_born_in_zone(binding, source))
                .map(CompletionAuthority::BornInZone)
        }
    });
    // Capture admission before the owner can transfer its record, but offer
    // retained custody before any refusal can forward a fresh terminal call.
    if let Some(outcome) = pending.resume_owned_continuation() {
        let Some(completion) = completion else {
            return CompletionRoute::InvalidCompletion;
        };
        let returned = match outcome {
            LifecycleOutcome::Returned { result, .. } => Some((result, original_argument0)),
            LifecycleOutcome::Redispatch
            | LifecycleOutcome::HostCustody
            | LifecycleOutcome::Transferred { .. } => None,
        };
        return finish(
            ordinal,
            original_argument0,
            FamilyRun {
                return_venue: ReturnVenue::Native,
                completion: crate::lifecycle::lifecycle_effect(&outcome),
                returned,
                forward_reason: ForwardReason::FamilyFallback,
            },
            pending,
            completion,
        );
    }
    let completion = match completion {
        Some(authority) => authority,
        None if family == Family::AllocatorControl => CompletionAuthority::AllocatorDiagnostic,
        None => {
            // No completion authority: nothing ran and nothing reruns.
            if let Some(route) =
                preflight_host_crossing(ordinal, false, original_argument0, pending)
            {
                return route;
            }
            let set = pending.crossing_set();
            let strict = pending.ring_first_strict();
            let decision = crate::crossing::evaluate_host_crossing(
                set,
                strict,
                Some(carrick_syscall_abi::CanonicalNr::new(ordinal)),
                pending.native_number(),
                None,
                |ret| pending.install_result(ret),
            );
            if decision == crate::crossing::HostCrossingDecision::Refused {
                pending.record_refusal(
                    pending
                        .crossing_set()
                        .refusal_bucket(pending.native_number()),
                );
                return CompletionRoute::Served;
            }
            pending.record_forwarded(ordinal);
            return CompletionRoute::Forward;
        }
    };
    if matches!(family, Family::Anonymous(_))
        && let Some(result) = pending.prepare_anonymous()
    {
        return finish(
            ordinal,
            original_argument0,
            result.into(),
            pending,
            completion,
        );
    }
    let setup = pending.lifecycle_available()
        && matches!(family, Family::Lifecycle(_))
        && matches!(ordinal, 99 | 132 | 135);
    // Native select owns its park and its output even when the slot owes
    // work. Let the IPC boundary settle that work, without replaying the
    // descriptor wait on the carrier.
    let transfer = pending.ipc_available()
        && (matches!(family, Family::Read | Family::Write | Family::EpollWait)
            || (family == Family::Poll && select_ordinal(CanonicalNr::new(ordinal))));
    let owned_descriptor = family == Family::Descriptor && pending.native_descriptor_owner();
    // Identity/resource operations complete synchronously under their owner.
    // Serve them before handing back metadata work; an absent owner still
    // declines through Unported crossing policy, never host identity replay.
    let owned_identity = matches!(family, Family::Identity(_) | Family::Sysinfo(_));
    // Yield has no host replay. Its in-ring result completes before the
    // ordinary pending-work handback, even when no sibling is runnable.
    let owned_yield = family == Family::Sched(SchedCall::Yield);
    let owned_clock = matches!(
        family,
        Family::ClockGetres | Family::ClockGettime | Family::RealtimeAlias | Family::Times
    );
    // Allocator control has no host implementation: replaying it on the host
    // returns ENOSYS. Serve it in ring so a metadata capacity miss enrolls on
    // the request wait queue and a completed step settles pending work via
    // CompleteWithWork.
    let owned_allocator_control = family == Family::AllocatorControl;
    // The execution venue, not its ISA, owns the settlement guarantee.
    let owned_continuation = pending.settles_owed_work_at_continuation_boundary()
        && matches!(
            family,
            Family::Signal(crate::signal::SignalCall::RtSigreturn)
                | Family::Lifecycle(LifecycleCall::Wait4 | LifecycleCall::WaitId)
        );
    // x86 has no replay transport for a declined call, and its crossing set
    // has no host server for a native service (exec, entropy): declining
    // one for owed work would refuse it. Its own completion boundary
    // settles that work (#2142).
    let owned_native_service = family == Family::NativeService
        && pending.crossing_set() == crate::crossing::HostCrossingSet::X86;
    if pending.owed_return_work()
        && !pending.resumes_operation()
        && !transfer
        && !setup
        && !owned_descriptor
        && !owned_identity
        && !owned_yield
        && !owned_clock
        && !owned_allocator_control
        && !owned_continuation
        && !owned_native_service
        && !(family == Family::Anonymous(AnonymousCall::Mmap)
            && pending.may_complete_advisory_mmap_before_work())
    {
        pending.declined_before_service(ordinal);
        pending.declined_for_work(ordinal);
        return finish(
            ordinal,
            original_argument0,
            FamilyRun {
                return_venue: ReturnVenue::Native,
                completion: FamilyCompletion::Forward,
                returned: None,
                forward_reason: if family == Family::Unported {
                    ForwardReason::Unported
                } else {
                    ForwardReason::FamilyFallback
                },
            },
            pending,
            completion,
        );
    }
    let mut result = serve_family(family, ordinal, pending);
    if result.completion != FamilyCompletion::Forward {
        return finish(ordinal, original_argument0, result, pending, completion);
    }
    if pending.owed_return_work() && !setup {
        pending.declined_for_work(ordinal);
        return finish(ordinal, original_argument0, result, pending, completion);
    }
    // File fallback follows the IPC authority's explicit decline, never a
    // retained operation's handback or completion. Only the scalar calls
    // have one: a socket's send or receive is no file write or read.
    result = match family {
        Family::Read if ordinal == crate::crossing::nr::READ.raw() => pending.file_read().into(),
        Family::Write if ordinal == crate::crossing::nr::WRITE.raw() => pending.file_write().into(),
        _ => result,
    };
    finish(ordinal, original_argument0, result, pending, completion)
}

/// The anonymous family retains an owned operation until settlement; only a
/// completed return or explicit decline publishes an entry counter.
pub enum ReservationDecision<W, R> {
    Forward,
    Return(i64),
    Work(W),
    Unavailable(R),
}
pub fn dispatch_anonymous<W, R>(
    decision: ReservationDecision<W, R>,
    record: impl FnOnce(bool),
) -> ReservationDecision<W, R> {
    match &decision {
        ReservationDecision::Forward => record(false),
        ReservationDecision::Return(_) => record(true),
        ReservationDecision::Work(_) | ReservationDecision::Unavailable(_) => {}
    }
    decision
}

#[cfg(test)]
mod ring_first_tests {
    use super::*;
    use crate::crossing::HostCrossingSet;
    use carrick_core_abi::{
        EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding, SnapshotGeneration,
    };
    use core::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn affinity_routes_are_shared_by_both_isas() {
        for (native, canonical, call) in [
            (203, 122, SchedCall::SetAffinity),
            (204, 123, SchedCall::GetAffinity),
        ] {
            let translated = carrick_syscall_abi::syscall_x86_64::canonical_x86_64(
                carrick_syscall_abi::NativeNr(native),
            )
            .unwrap();
            assert_eq!(translated.raw(), canonical);
            assert_eq!(route_x86(canonical, u64::MAX), Family::Sched(call));
            assert_eq!(route_aarch64(canonical, u64::MAX), Family::Sched(call));
        }
    }

    #[test]
    fn writev_dispatches_through_the_ipc_writer_without_scalar_file_fallback() {
        struct Writer {
            calls: usize,
            completion: FamilyCompletion,
        }
        impl<'a> PendingFamilies<'a> for Writer {
            fn binding(&self) -> Option<ExecutionBinding> {
                Some(ExecutionBinding {
                    task: EntryTaskKey::from_raw(1),
                    generation: SnapshotGeneration::from_raw(1),
                    mm: EntryMmKey::from_raw(1),
                    thread_generation: EntryThreadGeneration::from_raw(1),
                })
            }
            fn crossing_set(&self) -> HostCrossingSet {
                HostCrossingSet::Aarch64
            }
            fn original_argument0(&self) -> u64 {
                1
            }
            fn install_result(&mut self, _: SyscallResult) {
                panic!("the IPC writer owns its frame result")
            }
            fn ipc_available(&self) -> bool {
                true
            }
            fn write(&mut self) -> FamilyCompletion {
                self.calls += 1;
                self.completion
            }
            fn file_write(&mut self) -> FamilyCompletion {
                panic!("a vector is never a scalar file buffer")
            }
        }
        for (completion, route) in [
            (FamilyCompletion::Complete(6), CompletionRoute::Served),
            (FamilyCompletion::Forward, CompletionRoute::Forward),
        ] {
            let mut writer = Writer {
                calls: 0,
                completion,
            };
            assert_eq!(
                dispatch(crate::crossing::nr::WRITEV.raw(), u64::MAX, &mut writer),
                route
            );
            assert_eq!(writer.calls, 1);
        }
    }

    #[test]
    fn native_exec_routes_to_the_native_service_on_both_isas() {
        for nr in [crate::crossing::nr::EXECVE, crate::crossing::nr::EXECVEAT] {
            assert_eq!(route_aarch64(nr.raw(), u64::MAX), Family::NativeService);
            assert_eq!(route_x86(nr.raw(), u64::MAX), Family::NativeService);
        }
    }

    #[test]
    fn native_exec_handoff_bypasses_host_crossing_refusal() {
        for (ordinal, native) in [(221, 221), (281, 281)] {
            let refused = [const { AtomicU64::new(0) }; 513];
            let mut pending = CarrierOwned {
                set: HostCrossingSet::Aarch64,
                mutate_forward: false,
                strict: true,
                state: crate::abi::entry::LinuxTaskState::new(),
                native: carrick_syscall_abi::NativeNr(native),
                admitted: true,
                result: 42,
                work: false,
                handback: false,
                signal_restore_calls: 0,
                stages: false,
                refused: &refused,
                forwarded: [const { AtomicU64::new(0) }; 512],
            };

            assert_eq!(
                dispatch(ordinal, 42, &mut pending),
                CompletionRoute::NativeService
            );
            assert_eq!(pending.result, 42);
            assert_eq!(
                pending.forwarded[ordinal as usize].load(Ordering::Relaxed),
                1
            );
            assert_eq!(pending.refused[ordinal as usize].load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn native_entropy_handoff_bypasses_host_crossing_refusal_on_both_isas() {
        for (set, native) in [(HostCrossingSet::X86, 318), (HostCrossingSet::Aarch64, 278)] {
            let ordinal = 278;
            let refused = [const { AtomicU64::new(0) }; 513];
            let mut pending = CarrierOwned {
                set,
                mutate_forward: false,
                strict: true,
                state: crate::abi::entry::LinuxTaskState::new(),
                native: carrick_syscall_abi::NativeNr(native),
                admitted: true,
                result: 42,
                work: false,
                handback: false,
                signal_restore_calls: 0,
                stages: false,
                refused: &refused,
                forwarded: [const { AtomicU64::new(0) }; 512],
            };

            assert_eq!(
                dispatch(ordinal, 42, &mut pending),
                CompletionRoute::NativeService
            );
            assert_eq!(pending.result, 42);
            assert_eq!(
                pending.forwarded[ordinal as usize].load(Ordering::Relaxed),
                1
            );
            assert_eq!(pending.refused[ordinal as usize].load(Ordering::Relaxed), 0);
        }
    }

    /// #2142: x86 has no replay transport for a declined call and no host
    /// server for an exec, so owed host work never declines a native
    /// service there: the exec reaches its owner, as it does without work.
    /// AArch64 still declines it to the host replay boundary, unchanged.
    #[test]
    fn native_exec_with_owed_work_reaches_its_owner_on_x86_only() {
        for (set, native, route) in [
            (HostCrossingSet::X86, 59, CompletionRoute::NativeService),
            (HostCrossingSet::Aarch64, 221, CompletionRoute::WithWork),
        ] {
            let ordinal = 221;
            let refused = [const { AtomicU64::new(0) }; 513];
            let mut pending = CarrierOwned {
                set,
                mutate_forward: false,
                strict: true,
                state: crate::abi::entry::LinuxTaskState::new(),
                native: carrick_syscall_abi::NativeNr(native),
                admitted: true,
                result: 42,
                work: true,
                handback: false,
                signal_restore_calls: 0,
                stages: false,
                refused: &refused,
                forwarded: [const { AtomicU64::new(0) }; 512],
            };
            assert_eq!(dispatch(ordinal, 42, &mut pending), route, "{set:?}");
            assert!(
                refused
                    .iter()
                    .all(|count| count.load(Ordering::Relaxed) == 0),
                "{set:?}: exec is never a counted refusal"
            );
        }
    }

    #[test]
    fn retained_owner_is_checked_before_unadmitted_forward() {
        struct RetainedOwner {
            resumed: bool,
        }
        impl<'a> PendingFamilies<'a> for RetainedOwner {
            fn binding(&self) -> Option<ExecutionBinding> {
                None
            }
            fn crossing_set(&self) -> HostCrossingSet {
                HostCrossingSet::Aarch64
            }
            fn original_argument0(&self) -> u64 {
                7
            }
            fn install_result(&mut self, _: SyscallResult) {
                panic!("no user result for exit")
            }
            fn resume_owned_continuation(&mut self) -> Option<LifecycleOutcome> {
                self.resumed = true;
                Some(LifecycleOutcome::Transferred {
                    progress: carrick_core::Served::Idle,
                    result: SyscallResult::new(0),
                })
            }
        }
        let mut pending = RetainedOwner { resumed: false };
        let route = dispatch(94, 0, &mut pending);
        assert!(
            pending.resumed,
            "retained owner must precede host crossing admission"
        );
        assert_eq!(
            route,
            CompletionRoute::InvalidCompletion,
            "missing completion authority must refuse, never replay exit_group"
        );
    }

    #[test]
    fn yield_without_a_scheduler_venue_still_completes_in_ring() {
        for (set, native) in [(HostCrossingSet::Aarch64, 124), (HostCrossingSet::X86, 24)] {
            let refused = [const { AtomicU64::new(0) }; 513];
            let mut pending = CarrierOwned {
                set,
                mutate_forward: false,
                strict: true,
                state: crate::abi::entry::LinuxTaskState::new(),
                native: carrick_syscall_abi::NativeNr(native),
                admitted: true,
                result: 42,
                work: false,
                handback: false,
                signal_restore_calls: 0,
                stages: false,
                refused: &refused,
                forwarded: [const { AtomicU64::new(0) }; 512],
            };
            assert_eq!(dispatch(124, 42, &mut pending), CompletionRoute::Served);
            assert_eq!(pending.result, 0);
            assert_eq!(pending.forwarded[124].load(Ordering::Relaxed), 0);
            assert_eq!(pending.refused[124].load(Ordering::Relaxed), 0);
        }
    }

    // No lifecycle or process venue: a terminal call still belongs to the
    // carrier, just as in x86's crossing set, until native custody serves it.
    struct CarrierOwned<'a> {
        set: HostCrossingSet,
        mutate_forward: bool,
        strict: bool,
        state: crate::abi::entry::LinuxTaskState,
        result: i64,
        native: carrick_syscall_abi::NativeNr,
        admitted: bool,
        work: bool,
        handback: bool,
        signal_restore_calls: u32,
        /// Whether the venue's retained host-file staging claims the call.
        stages: bool,
        refused: &'a [AtomicU64; 513],
        forwarded: [AtomicU64; 512],
    }
    impl<'a> PendingFamilies<'a> for CarrierOwned<'a> {
        fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
            match self.set {
                HostCrossingSet::X86 => carrick_guest_arch::GuestIsa::X86_64,
                HostCrossingSet::Aarch64 => carrick_guest_arch::GuestIsa::Aarch64,
            }
        }
        fn binding(&self) -> Option<ExecutionBinding> {
            if !self.admitted {
                return None;
            }
            Some(ExecutionBinding {
                task: EntryTaskKey::from_raw(1),
                generation: SnapshotGeneration::from_raw(1),
                mm: EntryMmKey::from_raw(1),
                thread_generation: EntryThreadGeneration::from_raw(1),
            })
        }
        fn signal_native(&mut self) -> Option<&mut dyn crate::signal::SignalNative<'a>> {
            Some(self)
        }
        fn lifecycle_native(&mut self) -> Option<&mut dyn crate::lifecycle::LifecycleNative<'a>> {
            ((self.set == HostCrossingSet::X86 && self.native.0 == 61)
                || (self.set == HostCrossingSet::Aarch64 && self.native.0 == 260 && self.work))
                .then_some(self as &mut dyn crate::lifecycle::LifecycleNative<'a>)
        }
        fn native_number(&self) -> Option<carrick_syscall_abi::NativeNr> {
            Some(self.native)
        }
        fn task_state(&self) -> Option<&crate::abi::entry::LinuxTaskState> {
            Some(&self.state)
        }
        fn host_work(&self) -> bool {
            self.work
        }
        fn resumes_operation(&self) -> bool {
            self.handback
        }
        fn prepare_anonymous(&mut self) -> Option<FamilyCompletion> {
            self.handback.then_some(FamilyCompletion::Handback)
        }
        fn futex(&mut self) -> FamilyCompletion {
            if self.mutate_forward {
                self.result = 0xbeef;
                self.work = true;
            }
            if self.handback {
                FamilyCompletion::Handback
            } else {
                FamilyCompletion::Forward
            }
        }
        fn crossing_set(&self) -> HostCrossingSet {
            self.set
        }
        fn settles_owed_work_at_continuation_boundary(&self) -> bool {
            self.set == HostCrossingSet::X86
        }
        fn ring_first_strict(&self) -> bool {
            self.strict
        }
        fn record_refusal(&self, bucket: usize) {
            self.refused[bucket].fetch_add(1, Ordering::Relaxed);
        }
        fn stage_native_host_file(&mut self) -> bool {
            self.stages
        }
        fn original_argument0(&self) -> u64 {
            self.result as u64
        }
        fn install_result(&mut self, result: SyscallResult) {
            self.result = result.raw();
        }
        fn record_forwarded(&self, nr: u64) {
            self.forwarded[nr as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    impl crate::lifecycle::UserCopy for CarrierOwned<'_> {
        fn copy_in(
            &mut self,
            _dst: &mut [u8],
            _src: carrick_guest_arch::UserVa,
        ) -> carrick_core::user_copy::CopyOutcome {
            carrick_core::user_copy::CopyOutcome::from_completed(false)
        }
        fn copy_out(
            &mut self,
            _dst: carrick_guest_arch::UserVa,
            _src: &[u8],
        ) -> carrick_core::user_copy::CopyOutcome {
            carrick_core::user_copy::CopyOutcome::from_completed(false)
        }
    }

    impl<'a> crate::signal::SignalNative<'a> for CarrierOwned<'a> {
        #[allow(clippy::panic)]
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> crate::signal::SignalOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }
        #[allow(clippy::panic)]
        fn finish_signal_output(
            &mut self,
            address: carrick_guest_arch::UserVa,
            bytes: alloc::vec::Vec<u8>,
        ) -> crate::signal::SignalOutcome {
            let _ = (address, bytes);
            panic!("eager test venue cannot retain an unavailable output")
        }

        fn arguments(&self) -> [u64; 6] {
            [0; 6]
        }
        fn process_signals(&mut self) -> Option<&mut dyn crate::signal::ProcessSignals> {
            None
        }
        fn current_blocked(&self) -> carrick_signal_core::policy::SigBlockMask {
            carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                carrick_signal_core::SignalSet::from_bits(0),
            )
        }
        fn set_current_blocked(&mut self, _mask: carrick_signal_core::policy::SigBlockMask) {}
        fn set_current_altstack(&mut self, _stack: crate::abi::thread::AltStack) {}
        fn current_pid(&self) -> u32 {
            1
        }
        fn current_tid(&self) -> u32 {
            1
        }
        fn restore_signal_frame(
            &mut self,
        ) -> Result<crate::signal::RestoredSignalFrame, carrick_syscall_abi::LinuxErrno> {
            self.signal_restore_calls += 1;
            Ok(crate::signal::RestoredSignalFrame {
                mask: self.current_blocked(),
                stack: crate::abi::thread::AltStack::DISABLED,
            })
        }
    }

    impl<'a> crate::lifecycle::LifecycleNative<'a> for CarrierOwned<'a> {
        #[allow(clippy::panic)]
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> crate::lifecycle::LifecycleOutcome {
            panic!("eager test venue cannot suspend guest memory")
        }
        #[allow(clippy::panic)]
        fn finish_signal_output(
            &mut self,
            address: carrick_guest_arch::UserVa,
            bytes: alloc::vec::Vec<u8>,
            work: bool,
        ) -> crate::lifecycle::LifecycleOutcome {
            let _ = (address, bytes, work);
            panic!("eager test venue cannot retain an unavailable output")
        }

        fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
            carrick_guest_arch::GuestIsa::X86_64
        }

        fn fail_lifecycle(&mut self, _: carrick_core_abi::NativeRunFailureReason) -> ! {
            panic!("unused lifecycle failure")
        }
        fn arguments(&self) -> [u64; 6] {
            [0; 6]
        }
        fn binding(&self) -> Option<ExecutionBinding> {
            None
        }
        fn task_state(&self) -> Option<&'a crate::abi::entry::LinuxTaskState> {
            None
        }
        fn thread(&self) -> Option<crate::thread::LifecycleThread<'a>> {
            None
        }
        fn born_slot(
            &self,
            _: &crate::abi::thread::ThreadLifecyclePage,
            _: crate::abi::thread::EntryRef,
        ) -> Option<&'a crate::abi::thread::ThreadControlSlot> {
            None
        }
        fn carrier_capabilities(
            &self,
        ) -> Option<carrick_core_abi::carrier_capabilities::CarrierCapabilities> {
            None
        }
        fn record_decline(&self, _: crate::abi::thread::LifecycleDecline) {}
        fn has_scheduler(&self) -> bool {
            false
        }
        fn user_sp(&mut self) -> Option<carrick_guest_arch::UserVa> {
            None
        }
        fn affinity(&self) -> Option<u64> {
            None
        }
        fn allocate_record(
            &mut self,
            _: carrick_sched_core::ThreadIdentity,
        ) -> Result<carrick_sched_core::RecordRef, carrick_sched_core::Exhausted> {
            panic!("unused record allocation")
        }
        fn free_record(&mut self, _: carrick_sched_core::RecordRef) {}
        fn can_prepare_child(
            &self,
            _: carrick_guest_arch::UserVa,
            _: Option<carrick_guest_arch::UserVa>,
        ) -> bool {
            false
        }
        fn prepare_child(
            &mut self,
            _: carrick_sched_core::RecordRef,
            _: crate::lifecycle::ChildContext,
        ) {
        }
        fn enqueue_born(
            &mut self,
            _: carrick_sched_core::RecordRef,
        ) -> crate::lifecycle::BornEnqueue {
            crate::lifecycle::BornEnqueue::Refused
        }
        fn exit_record(
            &self,
        ) -> Result<crate::lifecycle::ExitRecord, carrick_sched_core::seat::ExitReleaseRefusal>
        {
            Err(carrick_sched_core::seat::ExitReleaseRefusal::NoRecord)
        }
        fn wake_child_tid(
            &mut self,
            _: carrick_core_abi::EntryMmKey,
            _: carrick_guest_arch::UserVa,
        ) -> bool {
            false
        }
        fn release_current(
            &mut self,
            _: carrick_sched_core::RecordRef,
            _: carrick_core::terminal::ZoneRetirement<'_, '_>,
        ) -> bool {
            false
        }
        fn run_next(&mut self, _: SyscallResult) -> (carrick_core_abi::Served, SyscallResult) {
            panic!("unused scheduler handoff")
        }
        fn result(&self) -> SyscallResult {
            SyscallResult::new(self.result)
        }
        fn set_result(&mut self, result: SyscallResult) {
            self.result = result.raw();
        }
        fn process_wait4(
            &mut self,
            _: crate::lifecycle::ProcessWaitPid,
            _: carrick_guest_arch::UserVa,
            _: crate::lifecycle::LinuxWaitOptions,
            _: carrick_guest_arch::UserVa,
        ) -> Option<crate::lifecycle::LifecycleOutcome> {
            Some(crate::lifecycle::LifecycleOutcome::Returned {
                result: SyscallResult::new(123),
                work: false,
            })
        }
    }

    #[test]
    fn x86_writev_is_staged_before_the_strict_crossing_refusal() {
        // #1954: writev stays outside the strict x86 crossing set, so a call
        // no venue stages still settles as counted ENOSYS and never leaks a
        // host replay. A call the retained host-file venue stages is offered
        // before that refusal (as ARM stages ahead of its operation route)
        // and completes on the Forward route without a refusal.
        assert!(!HostCrossingSet::X86.is_allowed(CanonicalNr::new(66)));
        for stages in [false, true] {
            let refused = [const { AtomicU64::new(0) }; 513];
            let mut pending = CarrierOwned {
                set: HostCrossingSet::X86,
                mutate_forward: false,
                strict: true,
                state: crate::abi::entry::LinuxTaskState::new(),
                native: carrick_syscall_abi::NativeNr(20),
                admitted: true,
                result: 42,
                work: false,
                handback: false,
                signal_restore_calls: 0,
                stages,
                refused: &refused,
                forwarded: [const { AtomicU64::new(0) }; 512],
            };
            let route = dispatch(66, u64::MAX, &mut pending);
            if stages {
                assert_eq!(route, CompletionRoute::Forward);
                assert_eq!(pending.result, 42, "the venue owns the staged result");
                assert_eq!(refused[20].load(Ordering::Relaxed), 0);
            } else {
                assert_eq!(route, CompletionRoute::Served);
                assert_eq!(pending.result, -38);
                assert_eq!(pending.forwarded[66].load(Ordering::Relaxed), 0);
                assert_eq!(refused[20].load(Ordering::Relaxed), 1);
            }
        }
    }

    #[test]
    fn x86_owned_wait4_survives_pending_host_work() {
        let refused = [const { AtomicU64::new(0) }; 513];
        let mut pending = CarrierOwned {
            set: HostCrossingSet::X86,
            mutate_forward: false,
            strict: true,
            state: crate::abi::entry::LinuxTaskState::new(),
            native: carrick_syscall_abi::NativeNr(61),
            admitted: true,
            result: 42,
            work: true,
            handback: false,
            signal_restore_calls: 0,
            stages: false,
            refused: &refused,
            forwarded: [const { AtomicU64::new(0) }; 512],
        };
        pending.state.mark_pending_host_work();
        assert_eq!(
            dispatch(carrick_syscall_abi::nr::WAIT4.raw(), u64::MAX, &mut pending),
            CompletionRoute::WithWork
        );
        assert_eq!(pending.result, 123);
        assert!(pending.state.has_pending_host_work());
    }

    /// A venue whose reservation owner serves `brk` whenever it is offered
    /// the call, and whose host work is the task's real doorbell word.
    struct OwedWorkVenue {
        set: HostCrossingSet,
        state: crate::abi::entry::LinuxTaskState,
        result: i64,
        reruns: u32,
        refused: AtomicU64,
        /// The venue's host-file staging finds no host request in a call
        /// it is offered, as x86 staging does for an empty poll set.
        stages_for_ring_owner: bool,
    }
    impl<'a> PendingFamilies<'a> for OwedWorkVenue {
        fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
            match self.set {
                HostCrossingSet::X86 => carrick_guest_arch::GuestIsa::X86_64,
                HostCrossingSet::Aarch64 => carrick_guest_arch::GuestIsa::Aarch64,
            }
        }
        fn binding(&self) -> Option<ExecutionBinding> {
            Some(ExecutionBinding {
                task: EntryTaskKey::from_raw(1),
                generation: SnapshotGeneration::from_raw(1),
                mm: EntryMmKey::from_raw(1),
                thread_generation: EntryThreadGeneration::from_raw(1),
            })
        }
        fn task_state(&self) -> Option<&crate::abi::entry::LinuxTaskState> {
            Some(&self.state)
        }
        fn crossing_set(&self) -> HostCrossingSet {
            self.set
        }
        fn ring_first_strict(&self) -> bool {
            true
        }
        fn native_number(&self) -> Option<carrick_syscall_abi::NativeNr> {
            Some(carrick_syscall_abi::NativeNr(match self.set {
                HostCrossingSet::X86 => 12,
                HostCrossingSet::Aarch64 => 214,
            }))
        }
        fn record_refusal(&self, _: usize) {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        fn anonymous(&mut self, _: AnonymousCall) -> FamilyCompletion {
            self.result = 0x4000_0000;
            FamilyCompletion::Complete(self.result)
        }
        fn may_serve_poll(&self) -> bool {
            true
        }
        fn poll(&mut self) -> FamilyCompletion {
            self.result = 0;
            FamilyCompletion::Complete(0)
        }
        fn stage_native_host_file(&mut self) -> bool {
            self.stages_for_ring_owner
        }
        fn staged_for_ring_owner(&self) -> bool {
            self.stages_for_ring_owner
        }
        fn rerun_after_owed_work(&mut self, _: u64) -> bool {
            if self.set == HostCrossingSet::X86 {
                self.reruns += 1;
                true
            } else {
                false
            }
        }
        fn original_argument0(&self) -> u64 {
            0
        }
        fn install_result(&mut self, result: SyscallResult) {
            self.result = result.raw();
        }
    }

    /// #2731: the first call an exec'd image makes arrives with host work
    /// owed. A `brk` declined for that work is "not now": the venue settles
    /// the work and the guest makes the unchanged call again. It is never
    /// answered ENOSYS and never counted as a refusal.
    #[test]
    fn brk_declined_for_owed_work_is_rerun_not_refused() {
        const UNTOUCHED: i64 = 77;
        // Canonical `brk`, as `AnonymousCall::from_canonical` names it.
        let brk = 214;
        for set in [HostCrossingSet::X86, HostCrossingSet::Aarch64] {
            let mut venue = OwedWorkVenue {
                set,
                state: crate::abi::entry::LinuxTaskState::new(),
                result: UNTOUCHED,
                reruns: 0,
                refused: AtomicU64::new(0),
                stages_for_ring_owner: false,
            };
            venue.state.mark_pending_host_work();
            assert_eq!(
                dispatch(brk, 0, &mut venue),
                CompletionRoute::WithWork,
                "{set:?}: a decline for owed work settles the work first"
            );
            assert_eq!(
                venue.result, UNTOUCHED,
                "{set:?}: the declined call has no result"
            );
            assert_eq!(venue.refused.load(Ordering::Relaxed), 0, "{set:?}");
            let boundary = venue.state.take_served_boundary();
            match set {
                HostCrossingSet::X86 => {
                    assert_eq!(venue.reruns, 1, "x86 rewinds onto its SYSCALL");
                    assert_eq!(
                        boundary,
                        Some(crate::abi::entry::ServedBoundary::RerunAfterWork { x0: 0 }),
                        "the x86 work port settles and reruns without reporting Completed"
                    );
                }
                HostCrossingSet::Aarch64 => {
                    assert_eq!(venue.reruns, 0);
                    assert_eq!(
                        boundary,
                        Some(crate::abi::entry::ServedBoundary::ForwardOriginal { x0: 0 }),
                        "ARM's boundary re-enters the original call"
                    );
                }
            }
            // The boundary took the doorbell: the rerun finds no owed work.
            assert!(venue.state.take_host_work_doorbell().is_some());
            assert_eq!(dispatch(brk, 0, &mut venue), CompletionRoute::Served);
            assert_eq!(venue.result, 0x4000_0000, "{set:?}: then success");
            assert_eq!(venue.refused.load(Ordering::Relaxed), 0, "{set:?}");
        }
    }

    /// #2791: x86 offers an unserved call to its host-file staging before
    /// the crossing table. An empty poll set names no host description, so
    /// the stage leaves the call with its ring owner. Declined for owed work,
    /// that owner has not answered yet: the call is rerun after the work,
    /// never forwarded to a venue that can only count an ENOSYS.
    #[test]
    fn poll_staged_for_its_ring_owner_under_owed_work_is_rerun() {
        const UNTOUCHED: i64 = 77;
        let ppoll = crate::crossing::nr::PPOLL.raw();
        let mut venue = OwedWorkVenue {
            set: HostCrossingSet::X86,
            state: crate::abi::entry::LinuxTaskState::new(),
            result: UNTOUCHED,
            reruns: 0,
            refused: AtomicU64::new(0),
            stages_for_ring_owner: true,
        };
        venue.state.mark_pending_host_work();
        assert_eq!(
            dispatch(ppoll, 0, &mut venue),
            CompletionRoute::WithWork,
            "a decline for owed work settles the work first"
        );
        assert_eq!(venue.result, UNTOUCHED, "the declined call has no result");
        assert_eq!(venue.reruns, 1, "x86 rewinds onto its SYSCALL");
        assert_eq!(
            venue.state.take_served_boundary(),
            Some(crate::abi::entry::ServedBoundary::RerunAfterWork { x0: 0 })
        );
        // The boundary took the doorbell: the rerun reaches the ring owner.
        assert!(venue.state.take_host_work_doorbell().is_some());
        assert_eq!(dispatch(ppoll, 0, &mut venue), CompletionRoute::Served);
        assert_eq!(venue.result, 0, "then the ring owner's answer");
        assert_eq!(venue.refused.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn x86_signal_return_restores_frame_with_owned_wait_work_pending() {
        let refused = [const { AtomicU64::new(0) }; 513];
        let mut pending = CarrierOwned {
            set: HostCrossingSet::X86,
            mutate_forward: false,
            strict: true,
            state: crate::abi::entry::LinuxTaskState::new(),
            native: carrick_syscall_abi::NativeNr(15),
            admitted: true,
            result: 42,
            work: true,
            handback: false,
            signal_restore_calls: 0,
            stages: false,
            refused: &refused,
            forwarded: [const { AtomicU64::new(0) }; 512],
        };
        pending.state.mark_pending_host_work();
        assert_eq!(
            dispatch(139, u64::MAX, &mut pending),
            CompletionRoute::WithWork
        );
        assert_eq!(pending.signal_restore_calls, 1);
        assert_eq!(pending.result, 42);
        assert!(pending.state.has_pending_host_work());
        assert_eq!(pending.refused[139].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn failed_entry_admission_cannot_bypass_crossing_policy() {
        let refused = [const { AtomicU64::new(0) }; 513];
        let mut pending = CarrierOwned {
            set: HostCrossingSet::Aarch64,
            mutate_forward: false,
            strict: true,
            state: crate::abi::entry::LinuxTaskState::new(),
            native: carrick_syscall_abi::NativeNr(174),
            admitted: false,
            result: 42,
            work: false,
            handback: false,
            signal_restore_calls: 0,
            stages: false,
            refused: &refused,
            forwarded: [const { AtomicU64::new(0) }; 512],
        };
        assert_eq!(
            dispatch(174, u64::MAX, &mut pending),
            CompletionRoute::Served
        );
        assert_eq!(pending.forwarded[174].load(Ordering::Relaxed), 0);
        assert_eq!(pending.result, -38);
        assert_eq!(pending.refused[174].load(Ordering::Relaxed), 1);
    }

    #[test]
    fn strict_arm_preserves_family_declines_handback_and_owed_work() {
        for (ordinal, work, handback, expected) in [
            (222, false, false, CompletionRoute::Forward),
            (226, false, false, CompletionRoute::Forward),
            (215, false, false, CompletionRoute::Forward),
            (27, false, false, CompletionRoute::Forward),
            (98, false, false, CompletionRoute::Forward),
            (98, false, true, CompletionRoute::Forward),
            (98, true, true, CompletionRoute::Forward),
            (222, true, true, CompletionRoute::Forward),
            (139, false, false, CompletionRoute::Served),
            (220, false, false, CompletionRoute::Forward),
            (260, false, false, CompletionRoute::Forward),
            (260, true, false, CompletionRoute::WithWork),
            (174, true, false, CompletionRoute::WithWork),
        ] {
            let refused = [const { AtomicU64::new(0) }; 513];
            let mut pending = CarrierOwned {
                set: HostCrossingSet::Aarch64,
                mutate_forward: false,
                strict: true,
                state: crate::abi::entry::LinuxTaskState::new(),
                native: carrick_syscall_abi::NativeNr(ordinal),
                admitted: true,
                result: 42,
                work,
                handback,
                signal_restore_calls: 0,
                stages: false,
                refused: &refused,
                forwarded: [const { AtomicU64::new(0) }; 512],
            };
            assert_eq!(
                dispatch(ordinal, u64::MAX, &mut pending),
                expected,
                "ordinal={ordinal} work={work} handback={handback}"
            );
            if ordinal == 260 && work {
                assert_eq!(
                    pending.result, 42,
                    "ARM wait4 must hand back before its owner runs"
                );
            }
            if ordinal == 174 {
                assert_eq!(
                    pending.result, -38,
                    "pending work must not leak host getuid"
                );
            }
            if ordinal == 174 {
                assert_eq!(pending.refused[174].load(Ordering::Relaxed), 1);
                assert_eq!(pending.forwarded[174].load(Ordering::Relaxed), 0);
                assert_eq!(
                    pending.state.take_served_boundary(),
                    Some(crate::abi::entry::ServedBoundary::Completed)
                );
            } else {
                assert_eq!(pending.result, 42);
                assert_eq!(pending.refused[ordinal as usize].load(Ordering::Relaxed), 0);
            }
        }
    }

    #[test]
    fn owed_work_does_not_replay_handback_accounted_forward_or_x86() {
        for (set, completion) in [
            (HostCrossingSet::Aarch64, FamilyCompletion::Handback),
            (HostCrossingSet::Aarch64, FamilyCompletion::AccountedForward),
            (HostCrossingSet::X86, FamilyCompletion::Forward),
        ] {
            let refused = [const { AtomicU64::new(0) }; 513];
            let mut pending = CarrierOwned {
                set,
                mutate_forward: false,
                strict: true,
                state: crate::abi::entry::LinuxTaskState::new(),
                native: carrick_syscall_abi::NativeNr(0),
                admitted: true,
                result: 42,
                work: true,
                handback: false,
                signal_restore_calls: 0,
                stages: false,
                refused: &refused,
                forwarded: [const { AtomicU64::new(0) }; 512],
            };
            assert_eq!(
                finish(
                    63,
                    42,
                    completion.into(),
                    &mut pending,
                    CompletionAuthority::AllocatorDiagnostic
                ),
                CompletionRoute::Forward,
                "{set:?} {completion:?}"
            );
            assert_eq!(
                pending.state.take_served_boundary(),
                None,
                "forward transport must not publish replay"
            );
        }
    }

    #[test]
    fn opt_out_arm_family_declines_with_work_keep_plain_forward() {
        for ordinal in [222, 98, 220, 260, 174, 160] {
            let refused = [const { AtomicU64::new(0) }; 513];
            let mut pending = CarrierOwned {
                set: HostCrossingSet::Aarch64,
                mutate_forward: false,
                strict: false,
                state: crate::abi::entry::LinuxTaskState::new(),
                native: carrick_syscall_abi::NativeNr(ordinal),
                admitted: true,
                result: 42,
                work: true,
                handback: false,
                signal_restore_calls: 0,
                stages: false,
                refused: &refused,
                forwarded: [const { AtomicU64::new(0) }; 512],
            };
            assert_eq!(
                dispatch(ordinal, u64::MAX, &mut pending),
                CompletionRoute::Forward,
                "ordinal={ordinal} opt-out must retain main's transport"
            );
            assert_eq!(pending.state.take_served_boundary(), None);
            assert_eq!(
                pending.forwarded[ordinal as usize].load(Ordering::Relaxed),
                1
            );
            assert_eq!(pending.refused[ordinal as usize].load(Ordering::Relaxed), 0);
            assert_eq!(pending.result, 42);
            assert!(pending.host_work(), "forward must retain owed host work");
        }
    }

    #[test]
    fn no_effect_arm_forward_replays_saved_argument_not_mutated_frame() {
        let refused = [const { AtomicU64::new(0) }; 513];
        let mut pending = CarrierOwned {
            set: HostCrossingSet::Aarch64,
            mutate_forward: true,
            strict: true,
            state: crate::abi::entry::LinuxTaskState::new(),
            native: carrick_syscall_abi::NativeNr(98),
            admitted: true,
            result: 42,
            work: false,
            handback: false,
            signal_restore_calls: 0,
            stages: false,
            refused: &refused,
            forwarded: [const { AtomicU64::new(0) }; 512],
        };
        assert_eq!(
            dispatch(98, u64::MAX, &mut pending),
            CompletionRoute::WithWork
        );
        assert_eq!(pending.result, 0xbeef);
        let boundary = pending.state.take_served_boundary();
        let committed = crate::abi::entry::LinuxTaskState::new();
        committed.record_commit_owed(42);
        assert_ne!(
            boundary,
            committed.take_served_boundary(),
            "an untouched call and a visible effect need different continuations"
        );
        assert_eq!(
            boundary,
            Some(crate::abi::entry::ServedBoundary::ForwardOriginal { x0: 42 })
        );
    }

    #[test]
    fn strict_arm_terminal_calls_without_process_owner_cross_to_carrier() {
        for ordinal in [93, 94] {
            let refused = [const { AtomicU64::new(0) }; 513];
            let mut pending = CarrierOwned {
                set: HostCrossingSet::Aarch64,
                mutate_forward: false,
                strict: true,
                state: crate::abi::entry::LinuxTaskState::new(),
                native: carrick_syscall_abi::NativeNr(ordinal),
                admitted: true,
                result: 42,
                work: false,
                handback: false,
                signal_restore_calls: 0,
                stages: false,
                refused: &refused,
                forwarded: [const { AtomicU64::new(0) }; 512],
            };
            assert_eq!(
                dispatch(ordinal, u64::MAX, &mut pending),
                CompletionRoute::Forward
            );
            assert_eq!(pending.result, 42, "exit status must reach the carrier");
            assert_eq!(
                pending.forwarded[ordinal as usize].load(Ordering::Relaxed),
                1
            );
            assert_eq!(pending.refused[ordinal as usize].load(Ordering::Relaxed), 0);
        }
    }

    /// #4078: every ring-owned `Family::Signal` call declined solely because
    /// host work is owed must settle that work via the completed boundary and
    /// rerun in the ring (or restore in ring on venues that settle work at
    /// continuation boundaries), never publishing `ForwardOriginal` to a host
    /// syscall dispatcher that has no signal-delivery authority.
    #[test]
    fn signal_calls_under_owed_work_never_publish_forward_original_on_either_isa() {
        struct SignalOwedWorkVenue {
            set: HostCrossingSet,
            state: crate::abi::entry::LinuxTaskState,
            native: u64,
            arg0: u64,
            result: i64,
            reruns: u32,
            allow_rerun: bool,
            signal_restore_calls: u32,
            refused: AtomicU64,
            forwarded: AtomicU64,
            served: AtomicU64,
        }
        impl<'a> PendingFamilies<'a> for SignalOwedWorkVenue {
            fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
                match self.set {
                    HostCrossingSet::X86 => carrick_guest_arch::GuestIsa::X86_64,
                    HostCrossingSet::Aarch64 => carrick_guest_arch::GuestIsa::Aarch64,
                }
            }
            fn binding(&self) -> Option<ExecutionBinding> {
                Some(ExecutionBinding {
                    task: EntryTaskKey::from_raw(1),
                    generation: SnapshotGeneration::from_raw(1),
                    mm: EntryMmKey::from_raw(1),
                    thread_generation: EntryThreadGeneration::from_raw(1),
                })
            }
            fn task_state(&self) -> Option<&crate::abi::entry::LinuxTaskState> {
                Some(&self.state)
            }
            fn crossing_set(&self) -> HostCrossingSet {
                self.set
            }
            fn settles_owed_work_at_continuation_boundary(&self) -> bool {
                self.set == HostCrossingSet::X86
            }
            fn ring_first_strict(&self) -> bool {
                true
            }
            fn native_number(&self) -> Option<carrick_syscall_abi::NativeNr> {
                Some(carrick_syscall_abi::NativeNr(self.native))
            }
            fn signal_native(&mut self) -> Option<&mut dyn crate::signal::SignalNative<'a>> {
                Some(self)
            }
            fn rerun_after_owed_work(&mut self, _: u64) -> bool {
                if self.allow_rerun {
                    self.reruns += 1;
                    true
                } else {
                    false
                }
            }
            fn original_argument0(&self) -> u64 {
                self.arg0
            }
            fn install_result(&mut self, result: SyscallResult) {
                self.result = result.raw();
            }
            fn record_refusal(&self, _: usize) {
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
            fn record_forwarded(&self, _: u64) {
                self.forwarded.fetch_add(1, Ordering::Relaxed);
            }
            fn record_served(&self, _: u64) {
                self.served.fetch_add(1, Ordering::Relaxed);
            }
        }
        impl crate::lifecycle::UserCopy for SignalOwedWorkVenue {
            fn copy_in(
                &mut self,
                _: &mut [u8],
                _: carrick_guest_arch::UserVa,
            ) -> carrick_core::user_copy::CopyOutcome {
                carrick_core::user_copy::CopyOutcome::from_completed(false)
            }
            fn copy_out(
                &mut self,
                _: carrick_guest_arch::UserVa,
                _: &[u8],
            ) -> carrick_core::user_copy::CopyOutcome {
                carrick_core::user_copy::CopyOutcome::from_completed(false)
            }
        }
        impl<'a> crate::signal::SignalNative<'a> for SignalOwedWorkVenue {
            #[allow(clippy::panic)]
            fn wait_guest_copy(
                &mut self,
                _: carrick_core::user_copy::GuestCopyRequest,
            ) -> crate::signal::SignalOutcome {
                panic!("unexpected guest copy wait")
            }
            #[allow(clippy::panic)]
            fn finish_signal_output(
                &mut self,
                _: carrick_guest_arch::UserVa,
                _: alloc::vec::Vec<u8>,
            ) -> crate::signal::SignalOutcome {
                panic!("unexpected signal output wait")
            }
            fn arguments(&self) -> [u64; 6] {
                [self.arg0, 0, 0, 8, 0, 0]
            }
            fn process_signals(&mut self) -> Option<&mut dyn crate::signal::ProcessSignals> {
                None
            }
            fn current_blocked(&self) -> carrick_signal_core::policy::SigBlockMask {
                carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                    carrick_signal_core::SignalSet::from_bits(0),
                )
            }
            fn set_current_blocked(&mut self, _: carrick_signal_core::policy::SigBlockMask) {}
            fn set_current_altstack(&mut self, _: crate::abi::thread::AltStack) {}
            fn current_pid(&self) -> u32 {
                1
            }
            fn current_tid(&self) -> u32 {
                1
            }
            fn restore_signal_frame(
                &mut self,
            ) -> Result<crate::signal::RestoredSignalFrame, carrick_syscall_abi::LinuxErrno>
            {
                self.signal_restore_calls += 1;
                Ok(crate::signal::RestoredSignalFrame {
                    mask: self.current_blocked(),
                    stack: crate::abi::thread::AltStack::DISABLED,
                })
            }
        }

        const UNTOUCHED: i64 = 0x5a5a_1234;
        const ARG0: u64 = 0xfeed_face_cafe_babe;
        // Every `Family::Signal` ordinal routed on both AArch64 and x86.
        let signal_ordinals: &[(u64, u64)] = &[
            (139, 15),  // rt_sigreturn
            (134, 13),  // rt_sigaction
            (129, 62),  // kill
            (130, 200), // tkill
            (131, 234), // tgkill
            (133, 130), // rt_sigsuspend
            (136, 127), // rt_sigpending
            (137, 128), // rt_sigtimedwait
            (138, 129), // rt_sigqueueinfo
            (240, 297), // rt_tgsigqueueinfo
            (102, 36),  // getitimer
            (103, 38),  // setitimer
        ];

        for &(canonical, x86_native) in signal_ordinals {
            for set in [HostCrossingSet::Aarch64, HostCrossingSet::X86] {
                assert!(
                    !set.is_allowed(carrick_syscall_abi::CanonicalNr::new(canonical)),
                    "canonical={canonical} set={set:?}: signal family must not be an allowed host crossing"
                );
                let mut venue = SignalOwedWorkVenue {
                    set,
                    state: crate::abi::entry::LinuxTaskState::new(),
                    native: if set == HostCrossingSet::X86 {
                        x86_native
                    } else {
                        canonical
                    },
                    arg0: ARG0,
                    result: UNTOUCHED,
                    reruns: 0,
                    allow_rerun: true,
                    signal_restore_calls: 0,
                    refused: AtomicU64::new(0),
                    forwarded: AtomicU64::new(0),
                    served: AtomicU64::new(0),
                };
                venue.state.mark_pending_host_work();
                assert_eq!(
                    dispatch(canonical, u64::MAX, &mut venue),
                    CompletionRoute::WithWork,
                    "canonical={canonical} set={set:?}: owed work must settle at boundary"
                );
                assert_eq!(
                    venue.result, UNTOUCHED,
                    "canonical={canonical} set={set:?}: declined call must not install an errno"
                );
                assert_eq!(
                    venue.refused.load(Ordering::Relaxed),
                    0,
                    "canonical={canonical} set={set:?}: owed work must never count a refusal"
                );
                assert_eq!(
                    venue.forwarded.load(Ordering::Relaxed),
                    0,
                    "canonical={canonical} set={set:?}: ring signal call must never forward to host"
                );
                if set == HostCrossingSet::X86 && canonical == 139 {
                    assert_eq!(
                        venue.state.take_served_boundary(),
                        Some(crate::abi::entry::ServedBoundary::Completed),
                        "canonical={canonical} set={set:?}: x86 rt_sigreturn ran and completed"
                    );
                    assert_eq!(venue.reruns, 0);
                    assert_eq!(venue.signal_restore_calls, 1);
                } else {
                    assert_eq!(
                        venue.state.take_served_boundary(),
                        Some(crate::abi::entry::ServedBoundary::RerunAfterWork { x0: ARG0 }),
                        "canonical={canonical} set={set:?}: must publish RerunAfterWork, never Completed"
                    );
                    assert_eq!(
                        venue.reruns, 1,
                        "canonical={canonical} set={set:?}: must rewind to rerun in ring"
                    );
                    assert_eq!(venue.signal_restore_calls, 0);
                    assert_eq!(venue.served.load(Ordering::Relaxed), 0);
                }
                // Settle the work doorbell and verify `rt_sigreturn` runs in ring on rerun.
                venue
                    .state
                    .take_host_work_doorbell()
                    .expect("owed work doorbell remains live until settled")
                    .settled();
                if canonical == 139 && set == HostCrossingSet::Aarch64 {
                    assert_eq!(dispatch(139, u64::MAX, &mut venue), CompletionRoute::Served);
                    assert_eq!(venue.signal_restore_calls, 1);
                    assert_eq!(venue.served.load(Ordering::Relaxed), 1);
                    assert_eq!(venue.forwarded.load(Ordering::Relaxed), 0);
                    assert_eq!(venue.refused.load(Ordering::Relaxed), 0);
                }
            }
        }

        // Negative witness 1: an ARM host crossing with no ring owner
        // (`openat`, 56) under owed host work keeps its `ForwardOriginal`
        // replay boundary: the host is its only server, and a rerun would
        // find no other.
        assert_eq!(route_aarch64(56, u64::MAX), Family::Unported);
        let mut openat = SignalOwedWorkVenue {
            set: HostCrossingSet::Aarch64,
            state: crate::abi::entry::LinuxTaskState::new(),
            native: 56,
            arg0: ARG0,
            result: UNTOUCHED,
            reruns: 0,
            allow_rerun: true,
            signal_restore_calls: 0,
            refused: AtomicU64::new(0),
            forwarded: AtomicU64::new(0),
            served: AtomicU64::new(0),
        };
        openat.state.mark_pending_host_work();
        assert_eq!(
            dispatch(56, u64::MAX, &mut openat),
            CompletionRoute::WithWork
        );
        assert_eq!(openat.reruns, 0);
        assert_eq!(
            openat.state.take_served_boundary(),
            Some(crate::abi::entry::ServedBoundary::ForwardOriginal { x0: ARG0 })
        );

        // Negative witness 2: when the venue refuses to rewind (`allow_rerun = false`),
        // `rt_sigreturn` must not falsely publish `ServedBoundary::Completed` with
        // zero frame restoration.
        let mut cannot_rewind = SignalOwedWorkVenue {
            set: HostCrossingSet::Aarch64,
            state: crate::abi::entry::LinuxTaskState::new(),
            native: 139,
            arg0: ARG0,
            result: UNTOUCHED,
            reruns: 0,
            allow_rerun: false,
            signal_restore_calls: 0,
            refused: AtomicU64::new(0),
            forwarded: AtomicU64::new(0),
            served: AtomicU64::new(0),
        };
        cannot_rewind.state.mark_pending_host_work();
        assert_eq!(
            dispatch(139, u64::MAX, &mut cannot_rewind),
            CompletionRoute::WithWork
        );
        assert_eq!(cannot_rewind.reruns, 0);
        assert_eq!(cannot_rewind.signal_restore_calls, 0);
        assert_ne!(
            cannot_rewind.state.take_served_boundary(),
            Some(crate::abi::entry::ServedBoundary::Completed),
            "a venue that refused to rewind must not claim Completed without restoring"
        );
    }

    /// #2941: a ring member's raw `exit` or `exit_group` entered while its
    /// task owes host work is declined before its lifecycle owner runs. That
    /// decline is "not now": the venue settles the work and reruns the call
    /// in ring. It never crosses to the host, which refuses a member's
    /// terminal (`ForwardAuthorityRefusal::HostTaskContext`) and kills the run.
    ///
    /// `wait4` and `waitid` are declined the same way on ARM: the host holds
    /// none of the ring's children, so a replay there answers `ECHILD` for a
    /// child that is alive. An x86 venue settles that work after the wait has
    /// run (`x86_owned_wait4_survives_pending_host_work`).
    #[test]
    fn exit_and_wait_calls_under_owed_work_rerun_in_ring() {
        const EITHER: &[HostCrossingSet] = &[HostCrossingSet::Aarch64, HostCrossingSet::X86];
        const ARM: &[HostCrossingSet] = &[HostCrossingSet::Aarch64];
        struct ExitOwedWorkVenue {
            set: HostCrossingSet,
            state: crate::abi::entry::LinuxTaskState,
            native: u64,
            result: i64,
            reruns: u32,
            allow_rerun: bool,
            refused: AtomicU64,
            forwarded: AtomicU64,
            served: AtomicU64,
        }
        impl<'a> PendingFamilies<'a> for ExitOwedWorkVenue {
            fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
                match self.set {
                    HostCrossingSet::X86 => carrick_guest_arch::GuestIsa::X86_64,
                    HostCrossingSet::Aarch64 => carrick_guest_arch::GuestIsa::Aarch64,
                }
            }
            fn binding(&self) -> Option<ExecutionBinding> {
                Some(ExecutionBinding {
                    task: EntryTaskKey::from_raw(1),
                    generation: SnapshotGeneration::from_raw(1),
                    mm: EntryMmKey::from_raw(1),
                    thread_generation: EntryThreadGeneration::from_raw(1),
                })
            }
            fn task_state(&self) -> Option<&crate::abi::entry::LinuxTaskState> {
                Some(&self.state)
            }
            fn crossing_set(&self) -> HostCrossingSet {
                self.set
            }
            fn settles_owed_work_at_continuation_boundary(&self) -> bool {
                self.set == HostCrossingSet::X86
            }
            fn ring_first_strict(&self) -> bool {
                true
            }
            fn native_number(&self) -> Option<carrick_syscall_abi::NativeNr> {
                Some(carrick_syscall_abi::NativeNr(self.native))
            }
            fn rerun_after_owed_work(&mut self, _: u64) -> bool {
                if self.allow_rerun {
                    self.reruns += 1;
                }
                self.allow_rerun
            }
            fn may_serve_descriptor(&self) -> bool {
                true
            }
            fn may_serve_poll(&self) -> bool {
                true
            }
            fn original_argument0(&self) -> u64 {
                ARG0
            }
            fn install_result(&mut self, result: SyscallResult) {
                self.result = result.raw();
            }
            fn record_refusal(&self, _: usize) {
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
            fn record_forwarded(&self, _: u64) {
                self.forwarded.fetch_add(1, Ordering::Relaxed);
            }
            fn record_served(&self, _: u64) {
                self.served.fetch_add(1, Ordering::Relaxed);
            }
        }
        impl crate::lifecycle::UserCopy for ExitOwedWorkVenue {
            fn copy_in(
                &mut self,
                _: &mut [u8],
                _: carrick_guest_arch::UserVa,
            ) -> carrick_core::user_copy::CopyOutcome {
                carrick_core::user_copy::CopyOutcome::from_completed(false)
            }
            fn copy_out(
                &mut self,
                _: carrick_guest_arch::UserVa,
                _: &[u8],
            ) -> carrick_core::user_copy::CopyOutcome {
                carrick_core::user_copy::CopyOutcome::from_completed(false)
            }
        }
        fn venue(set: HostCrossingSet, native: u64, allow_rerun: bool) -> ExitOwedWorkVenue {
            let venue = ExitOwedWorkVenue {
                set,
                state: crate::abi::entry::LinuxTaskState::new(),
                native,
                result: UNTOUCHED,
                reruns: 0,
                allow_rerun,
                refused: AtomicU64::new(0),
                forwarded: AtomicU64::new(0),
                served: AtomicU64::new(0),
            };
            venue.state.mark_pending_host_work();
            venue
        }

        const UNTOUCHED: i64 = 0x5a5a_4321;
        // Asymmetric high bits: a replay boundary would carry this word.
        const ARG0: u64 = 0xc0de_0000_0000_2941;
        // (canonical, x86 native): exit, exit_group, wait4, waitid.
        for (canonical, x86_native, sets) in [
            (93_u64, 60_u64, EITHER),
            (94, 231, EITHER),
            (260, 61, ARM),
            (95, 247, ARM),
        ] {
            for &set in sets {
                let native = if set == HostCrossingSet::X86 {
                    x86_native
                } else {
                    canonical
                };
                let mut call = venue(set, native, true);
                assert_eq!(
                    dispatch(canonical, u64::MAX, &mut call),
                    CompletionRoute::WithWork,
                    "canonical={canonical} set={set:?}: owed work settles at the boundary"
                );
                assert_eq!(
                    call.reruns, 1,
                    "canonical={canonical} set={set:?}: the declined call reruns in ring"
                );
                assert_eq!(
                    call.forwarded.load(Ordering::Relaxed),
                    0,
                    "canonical={canonical} set={set:?}: a ring-owned call never crosses to the host"
                );
                assert_eq!(call.refused.load(Ordering::Relaxed), 0);
                assert_eq!(call.served.load(Ordering::Relaxed), 0);
                assert_eq!(
                    call.result, UNTOUCHED,
                    "canonical={canonical} set={set:?}: a declined call installs no result"
                );
                assert_eq!(
                    call.state.take_served_boundary(),
                    Some(crate::abi::entry::ServedBoundary::RerunAfterWork { x0: ARG0 }),
                    "canonical={canonical} set={set:?}: RerunAfterWork, never Completed or host replay"
                );
                assert!(
                    call.state.has_pending_host_work(),
                    "canonical={canonical} set={set:?}: the owed work stays for its boundary"
                );

                // Refusal: a venue that cannot rewind keeps the old route and
                // never claims RerunAfterWork or Completed for a call it did not run.
                let mut stuck = venue(set, native, false);
                let route = dispatch(canonical, u64::MAX, &mut stuck);
                assert_eq!(stuck.reruns, 0);
                assert!(!matches!(
                    stuck.state.take_served_boundary(),
                    Some(
                        crate::abi::entry::ServedBoundary::Completed
                            | crate::abi::entry::ServedBoundary::RerunAfterWork { .. }
                    )
                ));
                assert_ne!(route, CompletionRoute::Served);
            }
        }

        // Every other call with a ring owner, chosen by `service_owner` across
        // both canonical numbers (0..512) and x86's private numbers, with the
        // descriptor and poll venues enabled. No owner is attached here, so
        // each one is declined; the host may see only the calls named below,
        // and every other ring-owned call must rerun once with no refusal.
        let mut hosted = alloc::vec::Vec::new();
        let mut served = alloc::vec::Vec::new();
        let mut missing_wiring = alloc::vec::Vec::new();
        for set in [HostCrossingSet::Aarch64, HostCrossingSet::X86] {
            let private = if set == HostCrossingSet::X86 {
                carrick_syscall_abi::CARRICK_PRIVATE_X86_TIME
                    ..carrick_syscall_abi::CARRICK_PRIVATE_X86_DUP2 + 1
            } else {
                0..0
            };
            for canonical in (0..512_u64).chain(private) {
                let owner = service_owner(CanonicalNr::new(canonical), u64::MAX);
                let ServiceOwner::Ring(family) = owner else {
                    continue;
                };
                let isa = match set {
                    HostCrossingSet::Aarch64 => carrick_guest_arch::GuestIsa::Aarch64,
                    HostCrossingSet::X86 => carrick_guest_arch::GuestIsa::X86_64,
                };
                let wired =
                    owner.family_for_venue(isa, CanonicalNr::new(canonical), u64::MAX, true, true);
                if wired == Family::Unported {
                    missing_wiring.push((set, canonical, family));
                    continue;
                }
                let mut call = venue(set, canonical, true);
                let route = dispatch(canonical, u64::MAX, &mut call);
                match route {
                    // Handed to the service that owns it, not to a host task.
                    CompletionRoute::NativeService => {
                        assert_eq!(
                            call.forwarded.load(Ordering::Relaxed),
                            1,
                            "{set:?} canonical={canonical} {family:?}: NativeService records one handoff"
                        );
                        assert_eq!(call.refused.load(Ordering::Relaxed), 0);
                    }
                    _ if call.forwarded.load(Ordering::Relaxed) != 0 => {
                        hosted.push((set, canonical, family, route));
                    }
                    CompletionRoute::WithWork if call.served.load(Ordering::Relaxed) != 0 => {
                        assert_eq!(call.reruns, 0);
                        assert_eq!(call.refused.load(Ordering::Relaxed), 0);
                        assert_eq!(
                            call.state.take_served_boundary(),
                            Some(crate::abi::entry::ServedBoundary::Completed),
                            "{set:?} canonical={canonical} {family:?}: served call must report Completed"
                        );
                        served.push((set, canonical, family));
                    }
                    CompletionRoute::WithWork => {
                        assert_eq!(
                            call.reruns, 1,
                            "{set:?} canonical={canonical} {family:?}: must rerun once"
                        );
                        assert_eq!(
                            call.refused.load(Ordering::Relaxed),
                            0,
                            "{set:?} canonical={canonical} {family:?}: must not be refused"
                        );
                        assert_eq!(
                            call.state.take_served_boundary(),
                            Some(crate::abi::entry::ServedBoundary::RerunAfterWork { x0: ARG0 }),
                            "{set:?} canonical={canonical} {family:?}: must publish RerunAfterWork"
                        );
                    }
                    other => panic!(
                        "{set:?} canonical={canonical} {family:?}: unexpected route {other:?} (reruns={} refused={})",
                        call.reruns,
                        call.refused.load(Ordering::Relaxed)
                    ),
                }
            }
        }
        // These ask their ring owner first, owed work or not. They leave only
        // where there is no owner to ask, and a rerun would find none either.
        use crate::sysinfo::SysinfoCall::Getcwd;
        use HostCrossingSet::{Aarch64, X86};
        assert_eq!(
            hosted,
            [
                (
                    Aarch64,
                    17,
                    Family::Sysinfo(Getcwd),
                    CompletionRoute::WithWork
                ),
                (
                    Aarch64,
                    113,
                    Family::ClockGettime,
                    CompletionRoute::WithWork
                ),
                (Aarch64, 114, Family::ClockGetres, CompletionRoute::WithWork),
                (Aarch64, 153, Family::Times, CompletionRoute::WithWork),
                (
                    Aarch64,
                    169,
                    Family::RealtimeAlias,
                    CompletionRoute::WithWork
                ),
                (X86, 17, Family::Sysinfo(Getcwd), CompletionRoute::Forward),
            ],
            "ring-owned calls sent to the host under owed work"
        );
        // `sched_yield` has no host replay: it completes in ring even under
        // owed work and settles the work on its return boundary.
        assert_eq!(
            served,
            [
                (Aarch64, 124, Family::Sched(crate::sched::SchedCall::Yield)),
                (X86, 124, Family::Sched(crate::sched::SchedCall::Yield)),
            ],
            "ring-owned calls served directly under owed work"
        );
        // The 8 ARM SysV IPC wiring gaps (`ISA_WIRING_GAP_CEILING`) plus
        // `CARRICK_PRIVATE_X86_POLL`, which `family_for_venue` leaves unrouted.
        use crate::ipc::IpcCall::{
            MsgCtl, MsgGet, MsgRcv, Msgsnd, SemCtl, SemGet, SemOp, SemTimedOp,
        };
        assert_eq!(
            missing_wiring,
            [
                (Aarch64, 186, Family::Ipc(MsgGet)),
                (Aarch64, 187, Family::Ipc(MsgCtl)),
                (Aarch64, 188, Family::Ipc(MsgRcv)),
                (Aarch64, 189, Family::Ipc(Msgsnd)),
                (Aarch64, 190, Family::Ipc(SemGet)),
                (Aarch64, 191, Family::Ipc(SemCtl)),
                (Aarch64, 192, Family::Ipc(SemTimedOp)),
                (Aarch64, 193, Family::Ipc(SemOp)),
                (
                    X86,
                    carrick_syscall_abi::CARRICK_PRIVATE_X86_POLL,
                    Family::Poll
                ),
            ],
            "ring-owned calls missing ISA wiring"
        );
    }

    /// #4174: a ring-owned `clone` (canonical 220, x86 56) entered while its
    /// task owes host work is declined before `serve_clone` runs
    /// (`CloneDispatchHostWork`). That decline is "not now": the venue settles
    /// the owed work and rewinds to rerun `clone` in ring. It never publishes
    /// `ForwardOriginal` to a host carrier (`soft_a64` / `cpl0`) that does not
    /// serve `DispatchOutcome::CloneThread`.
    #[test]
    fn clone_calls_under_owed_work_rerun_in_ring_on_either_isa() {
        struct CloneOwedWorkVenue {
            set: HostCrossingSet,
            strict: bool,
            state: crate::abi::entry::LinuxTaskState,
            native: u64,
            result: i64,
            reruns: u32,
            allow_rerun: bool,
            exit_declined: AtomicU64,
            clone_declined: AtomicU64,
            refused: AtomicU64,
            forwarded: AtomicU64,
            served: AtomicU64,
        }
        impl<'a> PendingFamilies<'a> for CloneOwedWorkVenue {
            fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
                match self.set {
                    HostCrossingSet::X86 => carrick_guest_arch::GuestIsa::X86_64,
                    HostCrossingSet::Aarch64 => carrick_guest_arch::GuestIsa::Aarch64,
                }
            }
            fn binding(&self) -> Option<ExecutionBinding> {
                Some(ExecutionBinding {
                    task: EntryTaskKey::from_raw(1),
                    generation: SnapshotGeneration::from_raw(1),
                    mm: EntryMmKey::from_raw(1),
                    thread_generation: EntryThreadGeneration::from_raw(1),
                })
            }
            fn task_state(&self) -> Option<&crate::abi::entry::LinuxTaskState> {
                Some(&self.state)
            }
            fn crossing_set(&self) -> HostCrossingSet {
                self.set
            }
            fn settles_owed_work_at_continuation_boundary(&self) -> bool {
                self.set == HostCrossingSet::X86
            }
            fn ring_first_strict(&self) -> bool {
                self.strict
            }
            fn native_number(&self) -> Option<carrick_syscall_abi::NativeNr> {
                Some(carrick_syscall_abi::NativeNr(self.native))
            }
            fn lifecycle_work_counters(&self) -> Option<LifecycleWorkCounters<'_>> {
                Some(LifecycleWorkCounters {
                    exit: &self.exit_declined,
                    clone: &self.clone_declined,
                })
            }
            fn rerun_after_owed_work(&mut self, _: u64) -> bool {
                if self.allow_rerun {
                    self.reruns += 1;
                }
                self.allow_rerun
            }
            fn may_serve_descriptor(&self) -> bool {
                true
            }
            fn may_serve_poll(&self) -> bool {
                true
            }
            fn original_argument0(&self) -> u64 {
                THREAD_CLONE_FLAGS
            }
            fn install_result(&mut self, result: SyscallResult) {
                self.result = result.raw();
            }
            fn record_refusal(&self, _: usize) {
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
            fn record_forwarded(&self, _: u64) {
                self.forwarded.fetch_add(1, Ordering::Relaxed);
            }
            fn record_served(&self, _: u64) {
                self.served.fetch_add(1, Ordering::Relaxed);
            }
        }
        impl crate::lifecycle::UserCopy for CloneOwedWorkVenue {
            fn copy_in(
                &mut self,
                _: &mut [u8],
                _: carrick_guest_arch::UserVa,
            ) -> carrick_core::user_copy::CopyOutcome {
                carrick_core::user_copy::CopyOutcome::from_completed(false)
            }
            fn copy_out(
                &mut self,
                _: carrick_guest_arch::UserVa,
                _: &[u8],
            ) -> carrick_core::user_copy::CopyOutcome {
                carrick_core::user_copy::CopyOutcome::from_completed(false)
            }
        }
        fn venue(
            set: HostCrossingSet,
            strict: bool,
            native: u64,
            allow_rerun: bool,
        ) -> CloneOwedWorkVenue {
            let venue = CloneOwedWorkVenue {
                set,
                strict,
                state: crate::abi::entry::LinuxTaskState::new(),
                native,
                result: UNTOUCHED,
                reruns: 0,
                allow_rerun,
                exit_declined: AtomicU64::new(0),
                clone_declined: AtomicU64::new(0),
                refused: AtomicU64::new(0),
                forwarded: AtomicU64::new(0),
                served: AtomicU64::new(0),
            };
            venue.state.mark_pending_host_work();
            venue
        }

        const UNTOUCHED: i64 = 0x5a5a_4174;
        // Exact pthread_create clone flags observed on cpython-hashlib (#4174).
        const THREAD_CLONE_FLAGS: u64 = 0x003d_0f00;

        for (set, strict, native) in [
            (HostCrossingSet::Aarch64, true, 220_u64),
            (HostCrossingSet::X86, true, 56_u64),
            (HostCrossingSet::X86, false, 56_u64),
        ] {
            let mut clone = venue(set, strict, native, true);
            assert_eq!(
                dispatch(220, u64::MAX, &mut clone),
                CompletionRoute::WithWork,
                "set={set:?} strict={strict}: owed work settles at boundary"
            );
            assert_eq!(
                clone.reruns, 1,
                "set={set:?} strict={strict}: declined clone must rewind to rerun in ring"
            );
            assert_eq!(
                clone.clone_declined.load(Ordering::Relaxed),
                1,
                "set={set:?} strict={strict}: CloneDispatchHostWork counted once"
            );
            assert_eq!(
                clone.forwarded.load(Ordering::Relaxed),
                0,
                "set={set:?} strict={strict}: declined clone must never forward to host"
            );
            assert_eq!(clone.refused.load(Ordering::Relaxed), 0);
            assert_eq!(clone.served.load(Ordering::Relaxed), 0);
            assert_eq!(clone.result, UNTOUCHED);
            assert_eq!(
                clone.state.take_served_boundary(),
                Some(crate::abi::entry::ServedBoundary::RerunAfterWork {
                    x0: THREAD_CLONE_FLAGS
                }),
                "set={set:?} strict={strict}: RerunAfterWork, never Completed or ForwardOriginal"
            );
            assert!(clone.state.has_pending_host_work());

            // Negative witness: when the venue refuses to rewind:
            // - On strict X86, `clone` is not an allowed host crossing, so the
            //   crossing table refuses it with `-ENOSYS` counted once and
            //   carries that refusal through `Completed`.
            // - On AArch64 and non-strict X86, the call did not run, so the
            //   venue must never install a result or falsely claim `Completed`.
            let mut stuck = venue(set, strict, native, false);
            let route = dispatch(220, u64::MAX, &mut stuck);
            assert_eq!(stuck.reruns, 0);
            if set == HostCrossingSet::X86 && strict {
                assert_eq!(stuck.refused.load(Ordering::Relaxed), 1);
                assert_eq!(
                    stuck.result,
                    carrick_syscall_abi::LINUX_ENOSYS.guest_retval()
                );
                assert_eq!(route, CompletionRoute::WithWork);
            } else {
                assert_eq!(stuck.result, UNTOUCHED);
                assert_ne!(
                    stuck.state.take_served_boundary(),
                    Some(crate::abi::entry::ServedBoundary::Completed),
                    "set={set:?} strict={strict}: no rewind, no Completed claim"
                );
                assert_ne!(route, CompletionRoute::Served);
            }
        }
    }

    /// #4142: an asynchronous preemption kick (`PENDING_HOST_KICK_BIT`, where
    /// `has_pending_host_work() == true` and `has_owed_return_work() == false`)
    /// must NOT decline in-ring syscalls (`futex`, `munmap`, `file_read`)
    /// pre-service: the call runs in ring and then crosses to the host as
    /// `CompletionRoute::WithWork` to honor the kick at the boundary. Real
    /// owed return work (`PENDING_HOST_WORK_BIT`, `has_owed_return_work() == true`)
    /// must still take both pre-service and post-IPC decline gates.
    #[test]
    fn host_preemption_kick_serves_in_ring_while_owed_work_still_declines() {
        use core::sync::atomic::{AtomicU64, Ordering};

        struct KickVsOwedVenue {
            set: HostCrossingSet,
            state: crate::abi::entry::LinuxTaskState,
            native: u64,
            result: i64,
            futex_calls: u64,
            munmap_calls: u64,
            file_read_calls: u64,
            declined_for_work: AtomicU64,
            forwarded: AtomicU64,
            refused: AtomicU64,
            served: AtomicU64,
        }
        impl PendingFamilies<'_> for KickVsOwedVenue {
            fn binding(&self) -> Option<ExecutionBinding> {
                Some(ExecutionBinding {
                    task: EntryTaskKey::from_raw(1),
                    generation: SnapshotGeneration::from_raw(1),
                    mm: EntryMmKey::from_raw(1),
                    thread_generation: EntryThreadGeneration::from_raw(1),
                })
            }
            fn futex(&mut self) -> FamilyCompletion {
                self.futex_calls += 1;
                self.result = 0;
                FamilyCompletion::Complete(0)
            }
            fn anonymous(&mut self, call: AnonymousCall) -> FamilyCompletion {
                if call == AnonymousCall::Munmap {
                    self.munmap_calls += 1;
                    self.result = 0;
                    FamilyCompletion::Complete(0)
                } else {
                    FamilyCompletion::Forward
                }
            }
            fn file_read(&mut self) -> FamilyCompletion {
                self.file_read_calls += 1;
                self.result = 7;
                FamilyCompletion::Complete(7)
            }
            fn task_state(&self) -> Option<&crate::abi::entry::LinuxTaskState> {
                Some(&self.state)
            }
            fn crossing_set(&self) -> HostCrossingSet {
                self.set
            }
            fn ring_first_strict(&self) -> bool {
                true
            }
            fn native_number(&self) -> Option<carrick_syscall_abi::NativeNr> {
                Some(carrick_syscall_abi::NativeNr(self.native))
            }
            fn original_argument0(&self) -> u64 {
                0
            }
            fn install_result(&mut self, result: SyscallResult) {
                self.result = result.raw();
            }
            fn declined_for_work(&self, _: u64) {
                self.declined_for_work.fetch_add(1, Ordering::Relaxed);
            }
            fn record_refusal(&self, _: usize) {
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
            fn record_forwarded(&self, _: u64) {
                self.forwarded.fetch_add(1, Ordering::Relaxed);
            }
            fn record_served(&self, _: u64) {
                self.served.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn make_venue(set: HostCrossingSet, native: u64, owed: bool) -> KickVsOwedVenue {
            let v = KickVsOwedVenue {
                set,
                state: crate::abi::entry::LinuxTaskState::new(),
                native,
                result: -999,
                futex_calls: 0,
                munmap_calls: 0,
                file_read_calls: 0,
                declined_for_work: AtomicU64::new(0),
                forwarded: AtomicU64::new(0),
                refused: AtomicU64::new(0),
                served: AtomicU64::new(0),
            };
            if owed {
                v.state.mark_pending_host_work();
            } else {
                v.state.mark_pending_host_kick();
            }
            v
        }

        for (set, futex_native, munmap_native, read_native) in [
            (HostCrossingSet::Aarch64, 98_u64, 215_u64, 63_u64),
            (HostCrossingSet::X86, 202_u64, 11_u64, 0_u64),
        ] {
            // 1. Preemption kick alone: futex serves in ring and exits WithWork.
            let mut v = make_venue(set, futex_native, false);
            assert_eq!(
                dispatch(98, 0, &mut v),
                CompletionRoute::WithWork,
                "set={set:?}: kick-only futex must serve in ring and exit WithWork"
            );
            assert_eq!(v.futex_calls, 1, "set={set:?}: futex must run in ring");
            assert_eq!(v.result, 0);
            assert_eq!(v.declined_for_work.load(Ordering::Relaxed), 0);
            assert_eq!(v.forwarded.load(Ordering::Relaxed), 0);
            assert_eq!(v.refused.load(Ordering::Relaxed), 0);

            // 2. Preemption kick alone: munmap serves in ring and exits WithWork
            //    (on x86 CPL0, pre-service decline returned -ENOSYS -> SIGSEGV).
            let mut v = make_venue(set, munmap_native, false);
            assert_eq!(
                dispatch(215, 0, &mut v),
                CompletionRoute::WithWork,
                "set={set:?}: kick-only munmap must serve in ring and exit WithWork"
            );
            assert_eq!(v.munmap_calls, 1, "set={set:?}: munmap must run in ring");
            assert_eq!(v.result, 0);
            assert_eq!(v.declined_for_work.load(Ordering::Relaxed), 0);
            assert_eq!(v.refused.load(Ordering::Relaxed), 0);

            // 3. Preemption kick alone: scalar read reaches file_read fallback
            //    (line 2151 gate) and exits WithWork.
            let mut v = make_venue(set, read_native, false);
            assert_eq!(
                dispatch(63, 0, &mut v),
                CompletionRoute::WithWork,
                "set={set:?}: kick-only read must reach file_read fallback and exit WithWork"
            );
            assert_eq!(v.file_read_calls, 1, "set={set:?}: file_read must run");
            assert_eq!(v.result, 7);
            assert_eq!(v.declined_for_work.load(Ordering::Relaxed), 0);

            // Negative controls: real owed return work STILL takes both decline gates.
            let mut v = make_venue(set, futex_native, true);
            let _ = dispatch(98, 0, &mut v);
            assert_eq!(
                v.futex_calls, 0,
                "set={set:?}: owed work must decline futex"
            );
            assert_eq!(v.declined_for_work.load(Ordering::Relaxed), 1);

            let mut v = make_venue(set, munmap_native, true);
            let _ = dispatch(215, 0, &mut v);
            assert_eq!(
                v.munmap_calls, 0,
                "set={set:?}: owed work must decline munmap"
            );
            assert_eq!(v.declined_for_work.load(Ordering::Relaxed), 1);

            let mut v = make_venue(set, read_native, true);
            let _ = dispatch(63, 0, &mut v);
            assert_eq!(
                v.file_read_calls, 0,
                "set={set:?}: owed work must skip file_read fallback"
            );
            assert_eq!(v.declined_for_work.load(Ordering::Relaxed), 1);
        }
    }
}

#[cfg(test)]
mod service_owner_tests {
    extern crate std;
    use super::*;
    use crate::crossing::{AllowedHostCrossing, HostCrossingSet};
    use carrick_guest_arch::GuestIsa;

    #[test]
    fn service_owner_preserves_both_isa_routes_and_crossing_policy() {
        for ordinal in (0..=512)
            .chain(
                carrick_syscall_abi::CARRICK_PRIVATE_X86_TIME
                    ..=carrick_syscall_abi::CARRICK_PRIVATE_X86_DUP2,
            )
            .chain([u64::MAX])
        {
            let canonical = CanonicalNr::new(ordinal);
            let owner = service_owner(canonical, u64::MAX);
            for previous in [
                route_aarch64(ordinal, u64::MAX),
                route_x86(ordinal, u64::MAX),
            ] {
                if previous != Family::Unported {
                    assert!(matches!(owner, ServiceOwner::Ring(_)));
                }
            }
            match owner {
                ServiceOwner::Ring(family) => assert_ne!(family, Family::Unported),
                ServiceOwner::Crossing(spec) | ServiceOwner::RingOwed(spec) => {
                    assert_eq!(spec.crossing.canonical(), owner_ordinal(canonical));
                    assert!(HostCrossingSet::Aarch64.is_allowed(owner_ordinal(canonical)));
                }
                ServiceOwner::CountedEnosys => {
                    assert!(!HostCrossingSet::Aarch64.is_allowed(canonical));
                    assert!(!HostCrossingSet::X86.is_allowed(canonical));
                }
            }
        }
        // Native family ownership wins over terminal and file crossing entries.
        for ordinal in [17, 63, 64, 93, 94, 221, 281] {
            assert!(matches!(
                service_owner(CanonicalNr::new(ordinal), u64::MAX),
                ServiceOwner::Ring(_)
            ));
        }
    }

    #[test]
    fn temporary_crossings_are_owed_to_ring() {
        for raw in 0..=512 {
            let ordinal = CanonicalNr::new(raw);
            let Some(crossing) = AllowedHostCrossing::from_canonical_aarch64(ordinal) else {
                continue;
            };
            if crossing.kind() == Some(crate::crossing::HostCrossingKind::Temporary) {
                assert!(
                    !matches!(service_owner(ordinal, u64::MAX), ServiceOwner::Crossing(_)),
                    "temporary crossing escapes ring retirement: {ordinal:?}"
                );
            }
        }
    }

    #[test]
    fn private_aliases_and_isa_gaps_are_explicit() {
        use crate::crossing::nr;
        use carrick_syscall_abi::{
            CARRICK_PRIVATE_X86_ALARM, CARRICK_PRIVATE_X86_DUP2, CARRICK_PRIVATE_X86_EPOLL_CREATE,
            CARRICK_PRIVATE_X86_FSTAT, CARRICK_PRIVATE_X86_LSTAT, CARRICK_PRIVATE_X86_NEWFSTATAT,
            CARRICK_PRIVATE_X86_PAUSE, CARRICK_PRIVATE_X86_POLL, CARRICK_PRIVATE_X86_SELECT,
            CARRICK_PRIVATE_X86_STAT, CARRICK_PRIVATE_X86_TIME,
        };
        for (alias, canonical) in [
            (
                CARRICK_PRIVATE_X86_PAUSE,
                carrick_syscall_abi::nr::RT_SIGSUSPEND,
            ),
            (CARRICK_PRIVATE_X86_STAT, nr::NEWFSTATAT),
            (CARRICK_PRIVATE_X86_FSTAT, nr::FSTAT),
            (CARRICK_PRIVATE_X86_LSTAT, nr::NEWFSTATAT),
            (CARRICK_PRIVATE_X86_NEWFSTATAT, nr::NEWFSTATAT),
            (CARRICK_PRIVATE_X86_POLL, nr::PPOLL),
            (CARRICK_PRIVATE_X86_SELECT, nr::PSELECT6),
            (CARRICK_PRIVATE_X86_EPOLL_CREATE, nr::EPOLL_CREATE1),
            (
                CARRICK_PRIVATE_X86_ALARM,
                carrick_syscall_abi::nr::SETITIMER,
            ),
            (CARRICK_PRIVATE_X86_TIME, nr::GETTIMEOFDAY),
            (CARRICK_PRIVATE_X86_DUP2, nr::DUP3),
        ] {
            assert_eq!(
                service_owner(CanonicalNr::new(alias), u64::MAX),
                service_owner(canonical, u64::MAX),
                "private alias {alias}"
            );
        }
        let mut gaps = 0;
        for raw in 0..=512 {
            let ordinal = CanonicalNr::new(raw);
            let owner = service_owner(ordinal, u64::MAX);
            for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                if matches!(
                    owner.wiring(isa, ordinal, u64::MAX),
                    WiredService::MissingRingFamily(_)
                ) {
                    gaps += 1;
                }
            }
        }
        assert_eq!(
            gaps, ISA_WIRING_GAP_CEILING,
            "retire the ISA wiring ceiling when a seam closes"
        );
    }

    #[test]
    fn service_owner_preserves_enabled_diagnostic_control_and_venue_guards() {
        for ordinal in (0..=512).chain(
            carrick_syscall_abi::CARRICK_PRIVATE_X86_TIME
                ..=carrick_syscall_abi::CARRICK_PRIVATE_X86_DUP2,
        ) {
            let canonical = CanonicalNr::new(ordinal);
            for control in [u64::MAX, ordinal] {
                let owner = service_owner(canonical, control);
                for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
                    for descriptor in [false, true] {
                        for poll in [false, true] {
                            let expected = if descriptor && descriptor_ordinal(canonical) {
                                Family::Descriptor
                            } else if ordinal == 73
                                || select_ordinal(canonical)
                                    && owner == ServiceOwner::Ring(Family::Poll)
                            {
                                if poll { Family::Poll } else { Family::Unported }
                            } else {
                                match isa {
                                    GuestIsa::Aarch64 => route_aarch64(ordinal, control),
                                    GuestIsa::X86_64 => route_x86(ordinal, control),
                                }
                            };
                            assert_eq!(
                                owner.family_for_venue(isa, canonical, control, descriptor, poll),
                                expected,
                                "ordinal={ordinal} control={control} isa={isa:?} descriptor={descriptor} poll={poll}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn service_owner_agrees_with_tsv_crossings_and_retains_wired_families() {
        for row in include_str!("../../../docs/design/arm-ring-first-flip.tsv")
            .lines()
            .skip(1)
        {
            let columns: std::vec::Vec<_> = row.split('\t').collect();
            let ordinal = CanonicalNr::new(columns[0].parse().unwrap());
            let crossing = AllowedHostCrossing::from_canonical_aarch64(ordinal);
            let expected_crossing = matches!(columns[9], "Forward-Allowlist" | "Temporary-forward")
                || matches!(ordinal.raw(), 93 | 94);
            assert_eq!(
                crossing.is_some(),
                expected_crossing,
                "TSV ordinal={ordinal:?}"
            );
            let owner = service_owner(ordinal, u64::MAX);
            if route_aarch64(ordinal.raw(), u64::MAX) != Family::Unported
                || route_x86(ordinal.raw(), u64::MAX) != Family::Unported
            {
                assert!(
                    matches!(owner, ServiceOwner::Ring(_)),
                    "lost wired owner {ordinal:?}"
                );
            } else if !matches!(owner, ServiceOwner::Ring(Family::Descriptor | Family::Poll)) {
                assert_eq!(
                    owner,
                    crossing.map_or(ServiceOwner::CountedEnosys, |crossing| {
                        if crossing.kind() == Some(crate::crossing::HostCrossingKind::Temporary) {
                            ServiceOwner::RingOwed(crossing.operand_spec())
                        } else {
                            ServiceOwner::Crossing(crossing.operand_spec())
                        }
                    })
                );
            }
        }
    }
}
