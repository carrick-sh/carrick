//! Linux pending-signal ownership, coalescing and delivery selection.
//!
//! Authority: signal(7), fork(2), execve(2). The owner serializes dequeue
//! and mask publication; signal-core supplies storage, not queue policy.

pub mod arm;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use carrick_signal_core::StandardSignalSlot;
use carrick_signal_core::policy::Signal;
pub use carrick_signal_core::{SignalSet, policy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Queued,
    Coalesced,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingEntry<T> {
    pub signal: Signal,
    pub info: Option<T>,
}

/// One process- or thread-owned pending set. Extracts the kernel queue's
/// first-standard/FIFO-real-time algorithm. StandardSignalSlot explicitly
/// retains the first instance; real-time instances use a FIFO VecDeque. The
/// production PendingQueue's replacement flag is not used by this policy.
/// Presence selection and count are O(1), enqueue/dequeue O(log 64), never a
/// traversal of payloads or other owners. Allocation/RLIMIT admission is the
/// consuming owner's responsibility before enqueue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSignals<T> {
    present: SignalSet,
    standard: Vec<(Signal, StandardSignalSlot<Option<T>>)>,
    realtime: Vec<(Signal, VecDeque<Option<T>>)>,
    count: usize,
}

impl<T> Default for PendingSignals<T> {
    fn default() -> Self {
        Self {
            present: SignalSet::EMPTY,
            standard: Vec::new(),
            realtime: Vec::new(),
            count: 0,
        }
    }
}

impl<T> PendingSignals<T> {
    pub const fn present(&self) -> SignalSet {
        self.present
    }
    pub const fn len(&self) -> usize {
        self.count
    }
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn enqueue(&mut self, signal: Signal, info: Option<T>) -> EnqueueOutcome {
        if signal.is_realtime() {
            match self.realtime.binary_search_by_key(&signal, |(s, _)| *s) {
                Ok(index) => self.realtime[index].1.push_back(info),
                Err(index) => {
                    let mut queue = VecDeque::new();
                    queue.push_back(info);
                    self.realtime.insert(index, (signal, queue));
                }
            }
        } else {
            match self.standard.binary_search_by_key(&signal, |(s, _)| *s) {
                Ok(index) => {
                    if !self.standard[index].1.publish_first(info) {
                        return EnqueueOutcome::Coalesced;
                    }
                }
                Err(index) => {
                    let mut slot = StandardSignalSlot::default();
                    let _ = slot.publish_first(info);
                    self.standard.insert(index, (signal, slot));
                }
            }
        }
        self.present = self.present.with(signal);
        self.count += 1;
        EnqueueOutcome::Queued
    }

    pub fn take_in(&mut self, selected: SignalSet) -> Option<PendingEntry<T>> {
        let signal = Signal::from_number(self.present.intersect(selected).lowest()?)?;
        let info = if signal.is_realtime() {
            let index = self
                .realtime
                .binary_search_by_key(&signal, |(s, _)| *s)
                .ok()?;
            let info = self.realtime[index].1.pop_front()?;
            if self.realtime[index].1.is_empty() {
                self.realtime.remove(index);
                self.present = self.present.without(signal);
            }
            info
        } else {
            let index = self
                .standard
                .binary_search_by_key(&signal, |(s, _)| *s)
                .ok()?;
            let info = self.standard.remove(index).1.take()?;
            self.present = self.present.without(signal);
            info
        };
        self.count -= 1;
        Some(PendingEntry { signal, info })
    }

    /// Move every pending entry into `destination`, keeping standard-signal
    /// coalescing (`destination` retains its first instance when already
    /// pending) and placing realtime instances ahead of newer entries already
    /// queued in `destination` while preserving FIFO order.
    pub fn prepend_into(&mut self, destination: &mut Self) {
        for (signal, mut slot) in core::mem::take(&mut self.standard) {
            if let Some(info) = slot.take() {
                let _ = destination.enqueue(signal, info);
            }
        }
        for (signal, mut queue) in core::mem::take(&mut self.realtime) {
            if queue.is_empty() {
                continue;
            }
            match destination
                .realtime
                .binary_search_by_key(&signal, |(s, _)| *s)
            {
                Ok(index) => {
                    let count = queue.len();
                    let dest_queue = &mut destination.realtime[index].1;
                    while let Some(info) = queue.pop_back() {
                        dest_queue.push_front(info);
                    }
                    destination.count += count;
                }
                Err(index) => {
                    destination.count += queue.len();
                    destination.realtime.insert(index, (signal, queue));
                }
            }
            destination.present = destination.present.with(signal);
        }
        self.present = SignalSet::EMPTY;
        self.count = 0;
    }

    /// Discard all selected instances (ignore installation/job control).
    /// Work depends on at most 64 signal keys, never queued payload population
    /// except destruction of the discarded payloads themselves.
    pub fn discard(&mut self, selected: SignalSet) {
        self.standard.retain(|(signal, _)| {
            if selected.contains(*signal) {
                self.count -= 1;
                false
            } else {
                true
            }
        });
        self.realtime.retain(|(signal, queue)| {
            if selected.contains(*signal) {
                self.count -= queue.len();
                false
            } else {
                true
            }
        });
        self.present = self.present.difference(selected);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingOwner {
    Thread,
    Process,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDelivery<T> {
    pub owner: PendingOwner,
    pub entry: PendingEntry<T>,
}

/// Preserve the kernel's lowest-number selection and thread-first same-number
/// tie. signal(7) specifies RT number/FIFO ordering, not cross-owner ties.
pub fn take_pending<T>(
    thread: &mut PendingSignals<T>,
    process: &mut PendingSignals<T>,
    selected: SignalSet,
) -> Option<PendingDelivery<T>> {
    let thread_signal = thread.present.intersect(selected).lowest();
    let process_signal = process.present.intersect(selected).lowest();
    let owner = match (thread_signal, process_signal) {
        (None, None) => return None,
        (Some(_), None) => PendingOwner::Thread,
        (None, Some(_)) => PendingOwner::Process,
        (Some(t), Some(p)) if t <= p => PendingOwner::Thread,
        (Some(_), Some(_)) => PendingOwner::Process,
    };
    let entry = match owner {
        PendingOwner::Thread => thread.take_in(selected)?,
        PendingOwner::Process => process.take_in(selected)?,
    };
    Some(PendingDelivery { owner, entry })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaleTarget;

/// The owner key must carry its existing graph incarnation/generation. This
/// consumes an exact task key for a process queue, or exact thread key for a
/// thread queue, rather than inventing IDs or looking up a reusable raw PID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalInbox<K, T> {
    key: K,
    pending: PendingSignals<T>,
}

impl<K: Eq, T> SignalInbox<K, T> {
    pub fn new(key: K) -> Self {
        Self {
            key,
            pending: PendingSignals::default(),
        }
    }
    pub fn pending(&self) -> &PendingSignals<T> {
        &self.pending
    }
    pub fn pending_mut(&mut self) -> &mut PendingSignals<T> {
        &mut self.pending
    }

    pub fn enqueue_for(
        &mut self,
        target: K,
        signal: Signal,
        info: Option<T>,
    ) -> Result<EnqueueOutcome, StaleTarget> {
        if target != self.key {
            return Err(StaleTarget);
        }
        Ok(self.pending.enqueue(signal, info))
    }

    pub fn for_fork(&self, child: K) -> Self {
        Self::new(child)
    }
    // Exec keeps this owner and its pending queue unchanged.
}

pub const RT_SIGSET_SIZE: u64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalCall {
    Kill,
    Tkill,
    Tgkill,
    RtSigsuspend,
    RtSigaction,
    RtSigpending,
    RtSigtimedwait,
    RtSigqueueinfo,
    RtSigreturn,
    RtTgsigqueueinfo,
    PidfdSendSignal,
    /// x86 `pause(2)`: `rt_sigsuspend` with the caller's current mask.
    Pause,
    /// `restart_syscall(2)`: resumes a stopped sleep or `poll` block, else `EINTR`.
    RestartSyscall,
    /// The per-process interval timer (#2876).
    Itimer(crate::itimer::ItimerCall),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalOutcome {
    /// The same task resumes a restored context without a result word.
    Restored,
    Returned {
        result: crate::abi::entry::SyscallResult,
        work: bool,
    },
    Transferred {
        progress: carrick_core_abi::Served,
        result: crate::abi::entry::SyscallResult,
    },
}

/// Whether the completed entry may consume pending delivery before its
/// executor completes the return work ledger.
///
/// An asynchronous host boundary kick (`PENDING_HOST_KICK_BIT`) still makes
/// `has_pending_host_work()` true so the return vector bounces to the host
/// before EL0 runs, but owes no unsettled syscall completion or wake ledger:
/// checking `has_owed_return_work()` lets signal delivery rewrite the user
/// frame before that bounce instead of deferring forever under short
/// preemption slices (#4142).
pub fn signal_delivery_before_work(
    route: crate::dispatch::CompletionRoute,
    task: &crate::abi::entry::LinuxTaskState,
) -> bool {
    route == crate::dispatch::CompletionRoute::Served && !task.has_owed_return_work()
}

pub fn signal_effect(outcome: &SignalOutcome) -> crate::dispatch::FamilyCompletion {
    use crate::dispatch::FamilyCompletion;
    match *outcome {
        SignalOutcome::Restored => FamilyCompletion::FrameRestored,
        SignalOutcome::Returned { result, work: true } => {
            FamilyCompletion::CompleteWithWork(result.raw())
        }
        SignalOutcome::Returned {
            result,
            work: false,
        } => FamilyCompletion::Complete(result.raw()),
        SignalOutcome::Transferred {
            progress: carrick_core_abi::Served::Returned { .. },
            result,
        } => FamilyCompletion::Switched(result.raw()),
        SignalOutcome::Transferred {
            progress: carrick_core_abi::Served::Idle,
            ..
        } => FamilyCompletion::Suspended,
    }
}

pub enum SignalWaitOutcome {
    Ready(
        carrick_signal_core::policy::Signal,
        Option<crate::abi::signal::LinuxSiginfo>,
    ),
    Pending,
}

/// A Linux-visible thread selector decoded from the syscall ABI, not an
/// admitted identity. Resolution must return an exact live scheduler record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalThreadSelector(i32);
impl SignalThreadSelector {
    pub const fn from_abi(raw: u64) -> Self {
        Self(raw as i32)
    }
    pub const fn positive(self) -> Option<core::num::NonZeroU32> {
        if self.0 > 0 {
            core::num::NonZeroU32::new(self.0 as u32)
        } else {
            None
        }
    }
}

/// A validated signal send, with signal zero represented as an existence probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalRequest {
    Probe,
    Deliver(carrick_signal_core::policy::Signal),
}
impl SignalRequest {
    pub fn from_abi(raw: u64) -> Result<Self, carrick_syscall_abi::LinuxErrno> {
        let number = raw as i32;
        if number == 0 {
            return Ok(Self::Probe);
        }
        carrick_signal_core::policy::Signal::from_number(number)
            .map(Self::Deliver)
            .ok_or(carrick_syscall_abi::LINUX_EINVAL)
    }
    pub const fn signal(self) -> Option<carrick_signal_core::policy::Signal> {
        match self {
            Self::Probe => None,
            Self::Deliver(signal) => Some(signal),
        }
    }
    pub const fn number(self) -> i32 {
        match self {
            Self::Probe => 0,
            Self::Deliver(signal) => signal.number(),
        }
    }
}

/// Signed kill(2) namespace selection, distinct from an admitted task key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalProcessSelector(i32);
impl SignalProcessSelector {
    pub const fn from_abi(raw: u64) -> Self {
        Self(raw as i32)
    }
    pub const fn abi_number(self) -> i32 {
        self.0
    }
}

/// Generated sender metadata cannot be confused with a user-supplied queue
/// record. Only queued records need the rt_sigqueueinfo forging restriction.
#[derive(Clone, Copy)]
pub enum SignalInfo {
    Generated(Option<crate::abi::signal::LinuxSiginfo>),
    Queued(crate::abi::signal::LinuxSiginfo),
}
#[derive(Clone, Copy)]
pub enum SignalTargetScope {
    CallingProcess,
    OtherProcess,
}
impl SignalInfo {
    /// rt_sigqueueinfo(2): only the calling process may receive forged
    /// kernel/ordinary-send codes. Generated kill/tgkill metadata is distinct.
    pub fn check_target(
        self,
        scope: SignalTargetScope,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        if let Self::Queued(info) = self
            && matches!(scope, SignalTargetScope::OtherProcess)
            && (info.si_code >= 0 || info.si_code == carrick_syscall_abi::LINUX_SI_TKILL)
        {
            return Err(carrick_syscall_abi::LINUX_EPERM);
        }
        Ok(())
    }
    pub fn payload(
        self,
        signal: carrick_signal_core::policy::Signal,
    ) -> Option<crate::abi::signal::LinuxSiginfo> {
        let payload = match self {
            Self::Generated(info) => info,
            Self::Queued(info) => Some(info),
        };
        // rt_sigqueueinfo(2): si_signo names the admitted signal, not a
        // caller-controlled header field in the queue payload.
        payload.map(|mut info| {
            info.si_signo = signal.number();
            info
        })
    }
}

pub trait ProcessSignals {
    fn force_sigsegv(
        &mut self,
        blocked: carrick_signal_core::policy::SigBlockMask,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno>;

    fn raise_sigpipe(&mut self) {}

    /// Whether this owner can publish a caught signal's frame to the
    /// process's user memory. An owner that cannot leaves an `rt_sigaction`
    /// installing a handler unrouted: accepting a handler it never delivers
    /// is a wrong result. Default and ignore dispositions need no frame.
    fn delivers_caught_signals(&mut self) -> bool {
        true
    }

    fn rt_sigaction(
        &mut self,
        signum: carrick_signal_core::policy::Signal,
        act: Option<carrick_signal_core::policy::Action>,
    ) -> Result<carrick_signal_core::policy::Action, carrick_syscall_abi::LinuxErrno>;

    fn rt_sigpending(&self, blocked: carrick_signal_core::policy::SigBlockMask) -> u64;

    fn kill(
        &mut self,
        pid: SignalProcessSelector,
        sig: SignalRequest,
        info: SignalInfo,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno>;

    fn tkill(
        &mut self,
        tid: SignalThreadSelector,
        sig: SignalRequest,
        info: SignalInfo,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno>;

    fn tgkill(
        &mut self,
        tgid: SignalThreadSelector,
        tid: SignalThreadSelector,
        sig: SignalRequest,
        info: SignalInfo,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno>;

    fn rt_sigtimedwait(
        &mut self,
        set: carrick_signal_core::SignalSet,
        timeout_ns: Option<u64>,
        info: carrick_guest_arch::UserVa,
    ) -> Result<SignalWaitOutcome, carrick_syscall_abi::LinuxErrno>;

    /// Whether this owner serves `nanosleep`/`clock_nanosleep` in ring. An
    /// owner with a host continuation (the run root) keeps that continuation,
    /// which also honours an embedder-controlled clock domain, wherever its
    /// crossing set carries the sleep ([`crate::sleep::SleepCall::host_continuation`]);
    /// elsewhere the ring serves it.
    fn sleeps_in_ring(&self) -> bool {
        false
    }

    /// The zone's published realtime calibration (`CLOCK_REALTIME` minus the
    /// guest counter epoch). `None` leaves `CLOCK_REALTIME` `TIMER_ABSTIME`
    /// sleeps unserved in ring, matching `FUTEX_CLOCK_REALTIME`.
    fn realtime_offset(&self) -> Option<u64> {
        None
    }

    /// Sleep in this owner's signal-interruptible member wait until the
    /// deadline. The outcome is the call's: 0 once the deadline has passed,
    /// a transferred park, or `EINTR` whose relative `remaining` output the
    /// owner retains until it is written.
    fn clock_sleep(
        &mut self,
        request: crate::sleep::SleepRequest,
    ) -> Result<SignalOutcome, carrick_syscall_abi::LinuxErrno> {
        let _ = request;
        Err(carrick_syscall_abi::LINUX_ENOSYS)
    }

    /// Swap (`Some`) or read (`None`) this process's `ITIMER_REAL`,
    /// answering the value it held before. `None` means this owner keeps no
    /// ring interval timer: the call stays a counted refusal.
    fn real_timer(
        &mut self,
        new: Option<crate::itimer::TimerValue>,
    ) -> Option<Result<crate::itimer::TimerValue, carrick_syscall_abi::LinuxErrno>> {
        let _ = new;
        None
    }

    /// true means this entry transferred its owned continuation to the scheduler.
    fn rt_sigsuspend(
        &mut self,
        mask: carrick_signal_core::policy::SigBlockMask,
        original: carrick_signal_core::policy::SigBlockMask,
    ) -> Result<bool, carrick_syscall_abi::LinuxErrno>;

    fn take_suspend_mask(&mut self) -> Option<carrick_signal_core::policy::SigBlockMask> {
        None
    }

    /// Resume a retained `restart_syscall(2)` block (`RestartBlock::Sleep`),
    /// or return `EINTR` when no block is armed.
    fn restart_syscall(&mut self) -> Result<SignalOutcome, carrick_syscall_abi::LinuxErrno> {
        Err(carrick_syscall_abi::LINUX_EINTR)
    }

    /// Whether a retained `RestartBlock::Poll` should dispatch via `PendingFamilies::poll`.
    fn has_poll_restart(&self) -> bool {
        false
    }

    /// A restored suspend mask can expose a different pending signal at this
    /// same user-return checkpoint. Never select a second handler after one
    /// was already selected under the temporary mask.
    fn take_deliverable_after_suspend(
        &mut self,
        temporary: &mut carrick_signal_core::policy::SigBlockMask,
        restored: carrick_signal_core::policy::SigBlockMask,
    ) -> Option<(
        carrick_signal_core::policy::Signal,
        Option<crate::abi::signal::LinuxSiginfo>,
        carrick_signal_core::policy::Action,
    )> {
        self.take_deliverable(*temporary).or_else(|| {
            if restored != *temporary {
                *temporary = restored;
                self.take_deliverable(restored)
            } else {
                None
            }
        })
    }

    fn take_deliverable(
        &mut self,
        blocked: carrick_signal_core::policy::SigBlockMask,
    ) -> Option<(
        carrick_signal_core::policy::Signal,
        Option<crate::abi::signal::LinuxSiginfo>,
        carrick_signal_core::policy::Action,
    )> {
        let _ = blocked;
        None
    }
}

pub trait SignalNative<'a>: crate::lifecycle::UserCopy {
    fn wait_guest_copy(
        &mut self,
        request: carrick_core::user_copy::GuestCopyRequest,
    ) -> SignalOutcome;
    /// Retain an already attempted output after `NotYet`, without retrying
    /// the user copy before transferring it to the continuation owner.
    fn finish_signal_output(
        &mut self,
        address: carrick_guest_arch::UserVa,
        bytes: alloc::vec::Vec<u8>,
    ) -> SignalOutcome;

    fn arguments(&self) -> [u64; 6];
    fn process_signals(&mut self) -> Option<&mut dyn ProcessSignals>;
    fn current_blocked(&self) -> carrick_signal_core::policy::SigBlockMask;
    fn set_current_blocked(&mut self, mask: carrick_signal_core::policy::SigBlockMask);
    fn set_current_altstack(&mut self, stack: crate::abi::thread::AltStack);
    fn current_pid(&self) -> u32;
    fn current_tid(&self) -> u32;
    fn current_uid(&self) -> u32 {
        0
    }
    fn restore_signal_frame(
        &mut self,
    ) -> Result<RestoredSignalFrame, carrick_syscall_abi::LinuxErrno>;
    fn force_sigsegv(&mut self) -> bool {
        let blocked = self.current_blocked();
        let forced = self
            .process_signals()
            .is_some_and(|p| p.force_sigsegv(blocked).is_ok());
        if forced {
            self.set_current_blocked(carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                blocked
                    .signals()
                    .without(carrick_signal_core::policy::Signal::SEGV),
            ));
        }
        forced
    }
}

pub fn invoke(call: SignalCall, native: &mut dyn SignalNative<'_>) -> Option<SignalOutcome> {
    use crate::abi::signal::{
        LINUX_EFAULT, LINUX_EINTR, LINUX_EINVAL, LINUX_ESRCH, LINUX_SI_TKILL, LINUX_SI_USER,
        LinuxSigaction, LinuxSiginfo, RT_SIGSET_SIZE,
    };
    use zerocopy::{FromBytes, IntoBytes};
    let args = native.arguments();
    let returned = |val: i64, work: bool| {
        Some(SignalOutcome::Returned {
            result: crate::abi::entry::SyscallResult::new(val),
            work,
        })
    };
    match call {
        SignalCall::RtSigaction => {
            let [signum, act_ptr, oldact_ptr, size, _, _] = args;
            if size != RT_SIGSET_SIZE {
                return returned(LINUX_EINVAL.guest_retval(), false);
            }
            let Some(signum) = Signal::from_number(signum as i32) else {
                return returned(LINUX_EINVAL.guest_retval(), false);
            };
            if act_ptr != 0 && signum.uncatchable() {
                return returned(LINUX_EINVAL.guest_retval(), false);
            }
            let new_action = if act_ptr != 0 {
                let mut bytes = [0u8; core::mem::size_of::<LinuxSigaction>()];
                match native.copy_in(&mut bytes, carrick_guest_arch::UserVa::new(act_ptr)) {
                    carrick_core::user_copy::CopyOutcome::Done => {}
                    carrick_core::user_copy::CopyOutcome::Fault => {
                        return returned(LINUX_EFAULT.guest_retval(), false);
                    }
                    carrick_core::user_copy::CopyOutcome::NotYet(request) => {
                        return Some(native.wait_guest_copy(request));
                    }
                }
                let Ok(newact) = LinuxSigaction::ref_from_bytes(&bytes) else {
                    return returned(LINUX_EFAULT.guest_retval(), false);
                };
                let disposition = match newact.sa_handler {
                    0 => carrick_signal_core::policy::Disposition::Default,
                    1 => carrick_signal_core::policy::Disposition::Ignore,
                    addr => carrick_signal_core::policy::Disposition::Handler(
                        carrick_signal_core::policy::HandlerAddress(addr),
                    ),
                };
                let flags = carrick_signal_core::policy::ActionFlags {
                    on_stack: newact.sa_flags & carrick_syscall_abi::LINUX_SA_ONSTACK != 0,
                    reset_hand: newact.sa_flags & carrick_syscall_abi::LINUX_SA_RESETHAND != 0,
                    nodefer: newact.sa_flags & carrick_syscall_abi::LINUX_SA_NODEFER != 0,
                    restart: newact.sa_flags & carrick_syscall_abi::LINUX_SA_RESTART != 0,
                    siginfo: newact.sa_flags & carrick_syscall_abi::LINUX_SA_SIGINFO != 0,
                    no_child_wait: newact.sa_flags & carrick_syscall_abi::LINUX_SA_NOCLDWAIT != 0,
                    no_child_stop: newact.sa_flags & carrick_syscall_abi::LINUX_SA_NOCLDSTOP != 0,
                };
                let restorer = if newact.sa_flags & carrick_syscall_abi::LINUX_SA_RESTORER != 0 {
                    Some(carrick_signal_core::policy::RestorerAddress(
                        newact.sa_restorer,
                    ))
                } else {
                    None
                };
                let mask = carrick_signal_core::SignalSet::from_bits(newact.sa_mask[0])
                    .without(carrick_signal_core::policy::Signal::KILL)
                    .without(carrick_signal_core::policy::Signal::STOP);
                Some(carrick_signal_core::policy::Action {
                    disposition,
                    flags,
                    mask,
                    restorer,
                })
            } else {
                None
            };
            // The owner exchanges old/new under one sighand admission.
            let current = {
                let signals = native.process_signals()?;
                // A handler the owner can never deliver is not accepted: the
                // call stays unrouted, a counted ENOSYS, until it can (#2645).
                if new_action.as_ref().is_some_and(|action| {
                    matches!(
                        action.disposition,
                        carrick_signal_core::policy::Disposition::Handler(_)
                    )
                }) && !signals.delivers_caught_signals()
                {
                    return None;
                }
                match signals.rt_sigaction(signum, new_action) {
                    Ok(action) => action,
                    Err(error) => {
                        return returned(error.guest_retval(), false);
                    }
                }
            };
            if oldact_ptr != 0 {
                let mut oldact = LinuxSigaction::empty();
                oldact.sa_handler = match current.disposition {
                    carrick_signal_core::policy::Disposition::Default => 0,
                    carrick_signal_core::policy::Disposition::Ignore => 1,
                    carrick_signal_core::policy::Disposition::Handler(addr) => addr.0,
                };
                let mut flags = 0u64;
                if current.flags.on_stack {
                    flags |= carrick_syscall_abi::LINUX_SA_ONSTACK;
                }
                if current.flags.siginfo {
                    flags |= carrick_syscall_abi::LINUX_SA_SIGINFO; // SA_SIGINFO
                }
                if current.flags.nodefer {
                    flags |= carrick_syscall_abi::LINUX_SA_NODEFER; // SA_NODEFER
                }
                if current.flags.reset_hand {
                    flags |= carrick_syscall_abi::LINUX_SA_RESETHAND; // SA_RESETHAND
                }
                if current.flags.restart {
                    flags |= carrick_syscall_abi::LINUX_SA_RESTART; // SA_RESTART
                }
                if current.flags.no_child_stop {
                    flags |= carrick_syscall_abi::LINUX_SA_NOCLDSTOP; // SA_NOCLDSTOP
                }
                if current.flags.no_child_wait {
                    flags |= carrick_syscall_abi::LINUX_SA_NOCLDWAIT; // SA_NOCLDWAIT
                }
                if let Some(restorer) = current.restorer {
                    flags |= carrick_syscall_abi::LINUX_SA_RESTORER; // SA_RESTORER
                    oldact.sa_restorer = restorer.0;
                }
                oldact.sa_flags = flags;
                oldact.sa_mask = [current.mask.bits()];
                let bytes = IntoBytes::as_bytes(&oldact);
                let address = carrick_guest_arch::UserVa::new(oldact_ptr);
                return match crate::lifecycle::copy_setup_output(native, address, bytes, false) {
                    Ok(()) => returned(0, false),
                    Err(crate::lifecycle::SignalSetupError::Errno(errno, work)) => {
                        returned(errno.guest_retval(), work)
                    }
                    Err(crate::lifecycle::SignalSetupError::Input(request)) => {
                        Some(native.wait_guest_copy(request))
                    }
                    Err(crate::lifecycle::SignalSetupError::Output {
                        address,
                        bytes,
                        work: _,
                    }) => Some(native.finish_signal_output(address, bytes)),
                };
            }
            returned(0, false)
        }
        SignalCall::RtSigpending => {
            let [set_ptr, size, _, _, _, _] = args;
            if size != RT_SIGSET_SIZE {
                return returned(LINUX_EINVAL.guest_retval(), false);
            }
            if set_ptr == 0 {
                return returned(LINUX_EFAULT.guest_retval(), false);
            }
            let blocked = native.current_blocked();
            let pending = {
                let signals = native.process_signals()?;
                signals.rt_sigpending(blocked)
            };
            if !native
                .copy_out(
                    carrick_guest_arch::UserVa::new(set_ptr),
                    &pending.to_le_bytes(),
                )
                .is_done()
            {
                return returned(LINUX_EFAULT.guest_retval(), false);
            }
            returned(0, false)
        }
        SignalCall::RtSigreturn => {
            let res = native.restore_signal_frame();
            match res {
                Ok(restored) => {
                    native.set_current_altstack(restored.stack);
                    native.set_current_blocked(restored.mask);
                    Some(SignalOutcome::Restored)
                }
                Err(_) => native.force_sigsegv().then_some(SignalOutcome::Restored),
            }
        }
        SignalCall::Kill => {
            let [pid, sig, _, _, _, _] = args;
            let pid = SignalProcessSelector::from_abi(pid);
            let sig = match SignalRequest::from_abi(sig) {
                Ok(request) => request,
                Err(errno) => return returned(errno.guest_retval(), false),
            };
            let sender_pid = native.current_pid() as i32;
            let sender_uid = native.current_uid();
            let info = if sig.signal().is_some() {
                Some(LinuxSiginfo::kill(
                    sig.number(),
                    LINUX_SI_USER,
                    sender_pid,
                    sender_uid,
                ))
            } else {
                None
            };
            let signals = native.process_signals()?;
            match signals.kill(pid, sig, SignalInfo::Generated(info)) {
                Ok(()) => returned(0, false),
                Err(e) => returned(e.guest_retval(), false),
            }
        }
        SignalCall::Tkill => {
            let [tid, sig, _, _, _, _] = args;
            let tid = SignalThreadSelector::from_abi(tid);
            let sig = match SignalRequest::from_abi(sig) {
                Ok(request) => request,
                Err(errno) => return returned(errno.guest_retval(), false),
            };
            let sender_pid = native.current_pid() as i32;
            let sender_uid = native.current_uid();
            let info = if sig.signal().is_some() {
                Some(LinuxSiginfo::kill(
                    sig.number(),
                    LINUX_SI_TKILL,
                    sender_pid,
                    sender_uid,
                ))
            } else {
                None
            };
            let signals = native.process_signals()?;
            match signals.tkill(tid, sig, SignalInfo::Generated(info)) {
                Ok(()) => returned(0, false),
                Err(e) => returned(e.guest_retval(), false),
            }
        }
        SignalCall::Tgkill => {
            let [tgid, tid, sig, _, _, _] = args;
            let tgid = SignalThreadSelector::from_abi(tgid);
            if tgid.positive().is_none() {
                return returned(LINUX_EINVAL.guest_retval(), false);
            }
            let tid = SignalThreadSelector::from_abi(tid);
            let sig = match SignalRequest::from_abi(sig) {
                Ok(request) => request,
                Err(errno) => return returned(errno.guest_retval(), false),
            };
            let sender_pid = native.current_pid() as i32;
            let sender_uid = native.current_uid();
            let info = if sig.signal().is_some() {
                Some(LinuxSiginfo::kill(
                    sig.number(),
                    LINUX_SI_TKILL,
                    sender_pid,
                    sender_uid,
                ))
            } else {
                None
            };
            let signals = native.process_signals()?;
            match signals.tgkill(tgid, tid, sig, SignalInfo::Generated(info)) {
                Ok(()) => returned(0, false),
                Err(e) => returned(e.guest_retval(), false),
            }
        }
        SignalCall::RtSigqueueinfo => {
            let [tgid, sig, uinfo_ptr, _, _, _] = args;
            let tgid = SignalProcessSelector::from_abi(tgid);
            let sig = match SignalRequest::from_abi(sig) {
                Ok(request) => request,
                Err(errno) => return returned(errno.guest_retval(), false),
            };
            if tgid.abi_number() <= 0 {
                return returned(LINUX_ESRCH.guest_retval(), false);
            }
            let mut bytes = [0u8; core::mem::size_of::<LinuxSiginfo>()];
            if !native
                .copy_in(&mut bytes, carrick_guest_arch::UserVa::new(uinfo_ptr))
                .is_done()
            {
                return returned(LINUX_EFAULT.guest_retval(), false);
            }
            let Ok(info) = LinuxSiginfo::ref_from_bytes(&bytes) else {
                return returned(LINUX_EFAULT.guest_retval(), false);
            };
            let signals = native.process_signals()?;
            match signals.kill(tgid, sig, SignalInfo::Queued(*info)) {
                Ok(()) => returned(0, false),
                Err(e) => returned(e.guest_retval(), false),
            }
        }
        SignalCall::RtTgsigqueueinfo => {
            let [tgid, tid, sig, uinfo_ptr, _, _] = args;
            let tgid = SignalThreadSelector::from_abi(tgid);
            if tgid.positive().is_none() {
                return returned(LINUX_EINVAL.guest_retval(), false);
            }
            let tid = SignalThreadSelector::from_abi(tid);
            let sig = match SignalRequest::from_abi(sig) {
                Ok(request) => request,
                Err(errno) => return returned(errno.guest_retval(), false),
            };
            let mut bytes = [0u8; core::mem::size_of::<LinuxSiginfo>()];
            if !native
                .copy_in(&mut bytes, carrick_guest_arch::UserVa::new(uinfo_ptr))
                .is_done()
            {
                return returned(LINUX_EFAULT.guest_retval(), false);
            }
            let Ok(info) = LinuxSiginfo::ref_from_bytes(&bytes) else {
                return returned(LINUX_EFAULT.guest_retval(), false);
            };
            let signals = native.process_signals()?;
            match signals.tgkill(tgid, tid, sig, SignalInfo::Queued(*info)) {
                Ok(()) => returned(0, false),
                Err(e) => returned(e.guest_retval(), false),
            }
        }
        // pidfd descriptors are still owned by the host dispatcher. Preserve
        // its validation, identity mapping, and signaling semantics.
        SignalCall::PidfdSendSignal => None,
        SignalCall::RtSigsuspend => {
            let [mask_ptr, size, _, _, _, _] = args;
            if size != RT_SIGSET_SIZE {
                return returned(LINUX_EINVAL.guest_retval(), false);
            }
            let mut bytes = [0u8; 8];
            match native.copy_in(&mut bytes, carrick_guest_arch::UserVa::new(mask_ptr)) {
                carrick_core::user_copy::CopyOutcome::Done => {}
                carrick_core::user_copy::CopyOutcome::Fault => {
                    return returned(LINUX_EFAULT.guest_retval(), false);
                }
                carrick_core::user_copy::CopyOutcome::NotYet(request) => {
                    return Some(native.wait_guest_copy(request));
                }
            }
            let mask_bits = u64::from_le_bytes(bytes);
            let mask = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                carrick_signal_core::SignalSet::from_bits(mask_bits),
            );
            native.process_signals()?;
            let original = native.current_blocked();
            native.set_current_blocked(mask);
            let signals = native.process_signals()?;
            match signals.rt_sigsuspend(mask, original) {
                Ok(true) => Some(SignalOutcome::Transferred {
                    progress: carrick_core_abi::Served::Idle,
                    result: crate::abi::entry::SyscallResult::new(LINUX_EINTR.guest_retval()),
                }),
                Ok(false) => returned(LINUX_EINTR.guest_retval(), false),
                Err(e) => {
                    native.set_current_blocked(original);
                    returned(e.guest_retval(), false)
                }
            }
        }
        SignalCall::Pause => {
            // pause(2) is a suspend under the mask the caller already has:
            // the same owned park, the same EINTR after the handler ran.
            native.process_signals()?;
            let current = native.current_blocked();
            let signals = native.process_signals()?;
            match signals.rt_sigsuspend(current, current) {
                Ok(true) => Some(SignalOutcome::Transferred {
                    progress: carrick_core_abi::Served::Idle,
                    result: crate::abi::entry::SyscallResult::new(LINUX_EINTR.guest_retval()),
                }),
                Ok(false) => returned(LINUX_EINTR.guest_retval(), false),
                Err(e) => returned(e.guest_retval(), false),
            }
        }
        SignalCall::Itimer(call) => crate::itimer::invoke(call, native),
        SignalCall::RestartSyscall => {
            let outcome = {
                let signals = native.process_signals()?;
                signals.restart_syscall()
            };
            match outcome {
                Ok(outcome) => Some(outcome),
                Err(e) => returned(e.guest_retval(), false),
            }
        }
        SignalCall::RtSigtimedwait => {
            let [uthese_ptr, uinfo_ptr, uts_ptr, size, _, _] = args;
            if size != RT_SIGSET_SIZE {
                return returned(LINUX_EINVAL.guest_retval(), false);
            }
            let mut bytes = [0u8; 8];
            if !native
                .copy_in(&mut bytes, carrick_guest_arch::UserVa::new(uthese_ptr))
                .is_done()
            {
                return returned(LINUX_EFAULT.guest_retval(), false);
            }
            let set = carrick_signal_core::SignalSet::from_bits(u64::from_le_bytes(bytes))
                .without(carrick_signal_core::policy::Signal::KILL)
                .without(carrick_signal_core::policy::Signal::STOP);
            let timeout_ns = if uts_ptr != 0 {
                let mut ts_bytes = [0u8; 16];
                if !native
                    .copy_in(&mut ts_bytes, carrick_guest_arch::UserVa::new(uts_ptr))
                    .is_done()
                {
                    return returned(LINUX_EFAULT.guest_retval(), false);
                }
                let mut sec_bytes = [0u8; 8];
                sec_bytes.copy_from_slice(&ts_bytes[0..8]);
                let sec = i64::from_le_bytes(sec_bytes);
                let mut nsec_bytes = [0u8; 8];
                nsec_bytes.copy_from_slice(&ts_bytes[8..16]);
                let nsec = i64::from_le_bytes(nsec_bytes);
                if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                    return returned(LINUX_EINVAL.guest_retval(), false);
                }
                Some(
                    (sec as u64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add(nsec as u64),
                )
            } else {
                None
            };
            let timedwait_res = {
                let signals = native.process_signals()?;
                signals.rt_sigtimedwait(set, timeout_ns, carrick_guest_arch::UserVa::new(uinfo_ptr))
            };
            match timedwait_res {
                Ok(SignalWaitOutcome::Pending) => Some(SignalOutcome::Transferred {
                    progress: carrick_core_abi::Served::Idle,
                    result: crate::abi::entry::SyscallResult::new(0),
                }),
                Ok(SignalWaitOutcome::Ready(sig, info)) => {
                    if uinfo_ptr != 0 {
                        let info = info.unwrap_or_else(|| {
                            LinuxSiginfo::kill(sig.number(), LINUX_SI_USER, 0, 0)
                        });
                        let bytes = IntoBytes::as_bytes(&info);
                        if !native
                            .copy_out(carrick_guest_arch::UserVa::new(uinfo_ptr), bytes)
                            .is_done()
                        {
                            return returned(LINUX_EFAULT.guest_retval(), false);
                        }
                    }
                    returned(sig.number() as i64, false)
                }
                Err(e) => returned(e.guest_retval(), false),
            }
        }
    }
}

/// Linux signal-stack minimum for the actual guest ISA. The arm64 UAPI needs
/// 5120 bytes; x86_64 retains its 2048-byte minimum.
pub const fn minimum_signal_stack_size(isa: carrick_guest_arch::GuestIsa) -> u64 {
    match isa {
        carrick_guest_arch::GuestIsa::Aarch64 => 5120,
        carrick_guest_arch::GuestIsa::X86_64 => 2048,
    }
}

/// Snapshot uc_stack and choose the handler stack without changing the saved SP.
pub fn delivery_stack(
    stack: crate::abi::thread::AltStack,
    interrupted_sp: carrick_guest_arch::UserVa,
    on_stack: bool,
) -> Option<(
    carrick_guest_arch::UserVa,
    carrick_syscall_abi::LinuxSignalStack,
)> {
    if stack.is_disabled() {
        return Some((
            interrupted_sp,
            carrick_syscall_abi::LinuxSignalStack {
                ss_flags: carrick_syscall_abi::LINUX_SS_DISABLE as i32,
                ..carrick_syscall_abi::LinuxSignalStack::empty()
            },
        ));
    }
    let top = stack.sp.checked_add(stack.size)?;
    let already_on = interrupted_sp.raw() > stack.sp && interrupted_sp.raw() <= top;
    let flags = stack.flags
        | if already_on {
            carrick_syscall_abi::LINUX_SS_ONSTACK as u32
        } else {
            0
        };
    let record = carrick_syscall_abi::LinuxSignalStack {
        ss_sp: stack.sp,
        ss_flags: flags as i32,
        _pad0: 0,
        ss_size: stack.size,
    };
    let selected = if on_stack && !already_on {
        carrick_guest_arch::UserVa::new(top)
    } else {
        interrupted_sp
    };
    Some((selected, record))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalFrameParams {
    pub stack: carrick_syscall_abi::LinuxSignalStack,
    pub signal: Signal,
    pub sigcode: i32,
    pub fault_addr: u64,
    /// Selected stack pointer base/top for placing the handler frame (`delivery_stack` output).
    pub sp: carrick_guest_arch::UserVa,
    /// Interrupted user stack pointer before alternate-stack selection, saved in public `ucontext`.
    pub interrupted_sp: carrick_guest_arch::UserVa,
    pub handler: carrick_guest_arch::UserVa,
    pub restorer: Option<carrick_guest_arch::UserVa>,
    pub mask: carrick_signal_core::policy::SigBlockMask,
}

/// Outcome of attempting to write a signal handler frame onto the user stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalFrameSetup {
    /// Frame bytes and handler entry state are published at this stack pointer.
    Installed(carrick_guest_arch::UserVa),
    /// User-stack write could not proceed yet due to address-space or service
    /// contention; machine registers were left untouched so the caller can park
    /// and rebuild after the holder releases.
    NotYet(carrick_core::user_copy::GuestCopyRequest),
}

pub trait SignalBackend: carrick_guest_arch::ArchTypes {
    fn setup_signal_frame<'a>(
        &mut self,
        frame: &mut Self::NativeFrame,
        params: SignalFrameParams,
        siginfo: Option<&'a [u8]>,
        fpstate: &[u8],
        copy_out: &mut dyn FnMut(
            carrick_guest_arch::UserVa,
            &[u8],
        ) -> carrick_core::user_copy::CopyOutcome,
    ) -> Result<SignalFrameSetup, Self::Error>;

    fn restore_signal_frame(
        &mut self,
        frame: &mut Self::NativeFrame,
        fpstate: &mut [u8],
        copy_in: &mut dyn FnMut(&mut [u8], carrick_guest_arch::UserVa) -> bool,
    ) -> Result<RestoredSignalFrame, Self::Error>;
}

/// The validated public frame's two thread-level signal settings. ISA
/// decoders construct this before publishing machine registers; the shared
/// owner commits both settings after the frame copy succeeds.
#[derive(Debug)]
pub struct RestoredSignalFrame {
    pub mask: carrick_signal_core::policy::SigBlockMask,
    pub stack: crate::abi::thread::AltStack,
}

/// Normalize the public `uc_stack` snapshot into the retained thread setting.
/// `SS_ONSTACK` describes the interrupted SP, not a configuration bit.
pub fn restored_altstack(
    stack: carrick_syscall_abi::LinuxSignalStack,
    isa: carrick_guest_arch::GuestIsa,
) -> Option<crate::abi::thread::AltStack> {
    let flags = stack.ss_flags as u32;
    let on_stack = carrick_syscall_abi::LINUX_SS_ONSTACK as u32;
    let disabled = carrick_syscall_abi::LINUX_SS_DISABLE as u32;
    let autodisarm = carrick_syscall_abi::LINUX_SS_AUTODISARM as u32;
    if flags & !(on_stack | disabled | autodisarm) != 0 {
        return None;
    }
    if flags == 0 && stack.ss_sp == 0 && stack.ss_size == 0 {
        return Some(crate::abi::thread::AltStack::DISABLED);
    }
    if flags & disabled != 0 {
        return (flags == disabled).then_some(crate::abi::thread::AltStack::DISABLED);
    }
    if stack.ss_size < minimum_signal_stack_size(isa)
        || stack.ss_sp.checked_add(stack.ss_size).is_none()
    {
        return None;
    }
    Some(crate::abi::thread::AltStack {
        sp: stack.ss_sp,
        size: stack.ss_size,
        flags: flags & autodisarm,
    })
}

#[cfg(test)]
mod signal_stack_tests {
    use super::*;
    use carrick_guest_arch::{GuestIsa, UserVa};
    use carrick_syscall_abi::LINUX_SS_ONSTACK;

    /// sigaltstack(2), LTP sigaltstack02: arm64's minimum is 5120 while
    /// x86_64 keeps its independent 2048-byte minimum.
    #[test]
    fn minimum_is_typed_by_guest_isa() {
        assert_eq!(minimum_signal_stack_size(GuestIsa::Aarch64), 5120);
        assert_eq!(minimum_signal_stack_size(GuestIsa::X86_64), 2048);
    }

    /// sigaltstack(2): for a downward-growing stack, its base is outside
    /// and its initial top SP is inside the active alternate stack.
    #[test]
    fn delivery_stack_uses_open_base_closed_top() {
        let retained = crate::abi::thread::AltStack {
            sp: 0x10_0000,
            size: 5120,
            flags: 0,
        };
        let (base_sp, base) = delivery_stack(retained, UserVa::new(0x10_0000), true).unwrap();
        let base_flags = base.ss_flags;
        assert_eq!(base_flags, 0);
        assert_eq!(base_sp.raw(), 0x10_0000 + 5120);
        let (top_sp, top) = delivery_stack(retained, UserVa::new(0x10_0000 + 5120), true).unwrap();
        let top_flags = top.ss_flags;
        assert_eq!(top_flags, LINUX_SS_ONSTACK as i32);
        assert_eq!(top_sp.raw(), 0x10_0000 + 5120);
    }
}
