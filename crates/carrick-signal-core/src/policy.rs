//! Pure Linux signal policy extracted from kernel/objects/signal.rs.
//!
//! Semantic authority: <https://man7.org/linux/man-pages/man7/signal.7.html>,
//! sigaction(2), sigprocmask(2), sigsuspend(2), wait(2), clone(2), fork(2)
//! and execve(2). Numbering is Linux asm-generic, as used by AArch64.
//! `carrick-abi` owns wire layouts; this core owns semantic domains and named
//! policy flags. The adapter translates the wire flags without duplicating ABI
//! records or importing host facilities.
//!
//! The consuming EL1 owner serializes action lookup/reset, pending dequeue and
//! mask publication in one transaction. No graph, lock or scheduler is created
//! here. Exact-generation keys are the caller's existing task/thread keys.

use alloc::collections::BTreeMap;

use crate::SignalSet;

/// Validated Linux kernel signal (1..=64), not libc's adjusted SIGRTMIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Signal(u8);

impl Signal {
    pub const ILL: Self = Self(4);
    pub const TRAP: Self = Self(5);
    pub const KILL: Self = Self(9);
    pub const BUS: Self = Self(7);
    pub const SEGV: Self = Self(11);
    pub const PIPE: Self = Self(13);
    pub const ALRM: Self = Self(14);
    pub const CHLD: Self = Self(17);
    pub const CONT: Self = Self(18);
    pub const STOP: Self = Self(19);
    pub const RTMIN: Self = Self(32);

    pub const fn from_number(number: i32) -> Option<Self> {
        if number >= 1 && number <= 64 {
            Some(Self(number as u8))
        } else {
            None
        }
    }

    pub const fn number(self) -> i32 {
        self.0 as i32
    }

    pub const fn bit(self) -> u64 {
        1u64 << (self.0 - 1)
    }

    pub const fn is_realtime(self) -> bool {
        self.0 >= Self::RTMIN.0
    }

    pub const fn uncatchable(self) -> bool {
        self.0 == Self::KILL.0 || self.0 == Self::STOP.0
    }
}

/// Typed block polarity. SIGKILL/SIGSTOP are removed at every construction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigBlockMask(SignalSet);

impl SigBlockMask {
    pub const NONE: Self = Self(SignalSet::EMPTY);

    pub const fn blocking_all_of(signals: SignalSet) -> Self {
        Self(signals.without(Signal::KILL).without(Signal::STOP))
    }

    pub const fn signals(self) -> SignalSet {
        self.0
    }

    pub const fn contains(self, signal: Signal) -> bool {
        self.0.contains(signal)
    }

    pub const fn select(self, pending: SignalSet) -> SignalSet {
        pending.difference(self.0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Disposition {
    #[default]
    Default,
    Ignore,
    Handler(HandlerAddress),
}

/// Guest handler address; never a host function pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandlerAddress(pub u64);

/// Guest rt_sigreturn trampoline address, never a host code pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestorerAddress(pub u64);

/// Architecture affects the return trampoline, not Linux signal numbering.
/// Frame layout and executable-address validation remain the HAL/owner's work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerReturnPolicy {
    Aarch64 { trampoline: RestorerAddress },
    X86_64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerReturnError {
    MissingRestorer,
}

/// Preflight a caught handler before committing entry. sigaction(2)'s
/// SA_RESTORER marks a libc-provided trampoline; x86_64 requires it, while
/// AArch64 has a kernel/vDSO fallback. An absent required trampoline is a
/// delivery fault for the consuming owner, not a sigaction-install errno.
pub fn handler_return(
    action: Action,
    architecture: HandlerReturnPolicy,
) -> Result<RestorerAddress, HandlerReturnError> {
    if let Some(restorer) = action.restorer {
        return Ok(restorer);
    }
    match architecture {
        HandlerReturnPolicy::Aarch64 { trampoline } => Ok(trampoline),
        HandlerReturnPolicy::X86_64 => Err(HandlerReturnError::MissingRestorer),
    }
}

/// Handler entry adds sa_mask and defers its own signal unless SA_NODEFER.
pub fn handler_block_mask(signal: Signal, action: Action, blocked: SigBlockMask) -> SigBlockMask {
    let mut set = blocked.signals().union(action.mask);
    if !action.flags.nodefer {
        set = set.with(signal);
    }
    SigBlockMask::blocking_all_of(set)
}

/// Named policy flags, translated from SA_* by the ABI adapter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActionFlags {
    pub reset_hand: bool,
    pub on_stack: bool,
    pub nodefer: bool,
    pub restart: bool,
    pub siginfo: bool,
    pub no_child_wait: bool,
    pub no_child_stop: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Action {
    pub disposition: Disposition,
    pub flags: ActionFlags,
    pub mask: SignalSet,
    /// Some iff SA_RESTORER is set, even if its supplied address is zero.
    pub restorer: Option<RestorerAddress>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionError {
    Uncatchable,
}

/// One sighand's actions. Missing entries are SIG_DFL. BTreeMap keys have a
/// fixed maximum population of 62; operation cost does not grow with tasks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionTable {
    actions: BTreeMap<Signal, Action>,
}

impl ActionTable {
    pub fn action(&self, signal: Signal) -> Action {
        self.actions.get(&signal).copied().unwrap_or_default()
    }

    /// Return the old action, or reject any installation on SIGKILL/SIGSTOP.
    pub fn install(&mut self, signal: Signal, action: Action) -> Result<Action, ActionError> {
        if signal.uncatchable() {
            return Err(ActionError::Uncatchable);
        }
        Ok(self.actions.insert(signal, action).unwrap_or_default())
    }

    /// Exec makes a private table: caught handlers reset and ignored actions
    /// stay ignored. Reset default metadata as the existing kernel Sighand does.
    pub fn clone_for_exec(&self) -> Self {
        let mut actions = BTreeMap::new();
        for (&signal, &action) in &self.actions {
            if action.disposition == Disposition::Ignore {
                actions.insert(signal, action);
            }
        }
        Self { actions }
    }

    /// CLONE_SIGHAND selects the exact existing authority; it does not copy
    /// or reference-count a second table. The caller publishes this edge in
    /// its graph. Clone flag validity (e.g. CLONE_VM) is admission policy.
    pub fn for_clone<K>(&self, existing_key: K, sharing: SighandSharing) -> ActionInheritance<K> {
        match sharing {
            SighandSharing::Share => ActionInheritance::Shared(existing_key),
            SighandSharing::Copy => ActionInheritance::Copied(self.clone()),
        }
    }

    /// Called after a signal has been selected and removed from pending state.
    /// SA_RESETHAND resets on entry, while the returned delivery keeps the
    /// original flags for this handler and interrupted wait.
    pub fn prepare_delivery(&mut self, signal: Signal, masks: &mut MaskState) -> Delivery {
        let action = self.action(signal);
        match action.disposition {
            Disposition::Ignore => Delivery::Ignore,
            Disposition::Default => default_delivery(signal),
            Disposition::Handler(address) => {
                if action.flags.reset_hand {
                    self.actions.insert(
                        signal,
                        Action {
                            disposition: Disposition::Default,
                            ..action
                        },
                    );
                }
                let effective = masks.effective();
                let restore_mask = masks.blocked;
                masks.temporary = None;
                masks.blocked = handler_block_mask(signal, action, effective);
                Delivery::Handler(HandlerDelivery {
                    address,
                    siginfo: action.flags.siginfo,
                    restart: action.flags.restart,
                    restore_mask,
                })
            }
        }
    }

    /// Signals whose current action cannot interrupt a blocking wait.
    pub fn non_interrupting_signals(&self) -> SignalSet {
        let mut set = SignalSet::EMPTY;
        let mut number = 1;
        while number <= 64 {
            if let Some(signal) = Signal::from_number(number)
                && !action_interrupts_wait(signal, self.action(signal))
            {
                set = set.with(signal);
            }
            number += 1;
        }
        set
    }
}

/// True iff delivering `signal` under `action` can interrupt a blocking
/// userspace wait (caught handler, default termination, or default stop/continue).
/// Ignored signals and default-ignore signals (`SIGCHLD`, `SIGURG`, `SIGWINCH`)
/// never interrupt a wait with `EINTR`.
pub const fn action_interrupts_wait(signal: Signal, action: Action) -> bool {
    match action.disposition {
        Disposition::Ignore => false,
        Disposition::Default => !matches!(default_delivery(signal), Delivery::Ignore),
        Disposition::Handler(_) => true,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SighandSharing {
    Share,
    Copy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionInheritance<K> {
    Shared(K),
    Copied(ActionTable),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandlerDelivery {
    pub address: HandlerAddress,
    pub siginfo: bool,
    pub restart: bool,
    /// Persistent pre-wait mask for temporary-mask waits, otherwise the
    /// interrupted thread mask. The owner saves this in the signal frame.
    pub restore_mask: SigBlockMask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Ignore,
    Continue,
    Stop,
    Terminate { core_dump: bool },
    Handler(HandlerDelivery),
}

pub const fn default_delivery(signal: Signal) -> Delivery {
    match signal.number() {
        17 | 23 | 28 => Delivery::Ignore,
        18 => Delivery::Continue,
        19..=22 => Delivery::Stop,
        3..=8 | 11 | 24 | 25 | 31 => Delivery::Terminate { core_dump: true },
        _ => Delivery::Terminate { core_dump: false },
    }
}

/// Whether the target is its PID namespace's init (`pid_namespaces(7)`).
/// The owner derives it from the target's namespace pid when the process is
/// admitted; a forked child is always a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PidNamespaceRole {
    /// Namespace pid 1: the init the protection applies to.
    Init,
    /// Any other member.
    Member,
}

impl PidNamespaceRole {
    pub const fn of_namespace_pid(namespace_pid: u32) -> Self {
        if namespace_pid == 1 {
            Self::Init
        } else {
            Self::Member
        }
    }
}

/// Where a signal comes from, relative to the target's PID namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalOrigin {
    /// Sent from an ancestor namespace (the host, a supervisor, a tty).
    Ancestor,
    /// Sent by a member of the target's own namespace, the target itself, or
    /// generated by the kernel without forcing it (timers, `SIGPIPE`, child
    /// notification).
    Namespace,
    /// A synchronous fault the kernel forces on the faulting thread.
    Fault,
    /// Already admitted under its origin and now being delivered. Admission
    /// decided `SIGKILL` and `SIGSTOP`; a catchable signal is judged against
    /// the disposition in place at delivery.
    Admitted,
}

/// True iff a namespace init discards `signal` instead of acting on it.
///
/// `pid_namespaces(7)`: init receives a signal from members of its namespace,
/// or from an ancestor namespace, only if it has established a handler for
/// it. `SIGKILL` and `SIGSTOP` are the exception: they are forcibly delivered
/// when sent from an ancestor namespace. A synchronous fault is forced and
/// stays lethal. Only a default action that terminates or stops is
/// discarded: a caught or ignored signal follows its disposition, and a
/// default-ignore or default-continue signal has nothing to discard.
///
/// The ring applies this rule at admission and at delivery. The host kernel
/// still has its own narrower check (`namespace::pid`): it never discards a
/// member's SIGKILL or SIGSTOP or a realtime signal, and its tests encode
/// that. Converging it onto this rule is a follow-up.
pub const fn namespace_init_discards(
    role: PidNamespaceRole,
    signal: Signal,
    disposition: Disposition,
    origin: SignalOrigin,
) -> bool {
    if !matches!(role, PidNamespaceRole::Init) || !matches!(disposition, Disposition::Default) {
        return false;
    }
    if !matches!(
        default_delivery(signal),
        Delivery::Terminate { .. } | Delivery::Stop
    ) {
        return false;
    }
    match origin {
        SignalOrigin::Fault => false,
        SignalOrigin::Namespace => true,
        SignalOrigin::Ancestor | SignalOrigin::Admitted => !signal.uncatchable(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskChange {
    Block(SignalSet),
    Unblock(SignalSet),
    Set(SignalSet),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskError {
    TemporaryActive,
}

/// A thread's persistent mask and its atomic temporary-mask wait selection.
/// The owner enrolls the wait and publishes this transition atomically with
/// respect to signal generation, avoiding the unblock-then-sleep lost wake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaskState {
    blocked: SigBlockMask,
    temporary: Option<SigBlockMask>,
}

impl MaskState {
    pub const fn new(blocked: SigBlockMask) -> Self {
        Self {
            blocked,
            temporary: None,
        }
    }

    pub fn effective(self) -> SigBlockMask {
        self.temporary.unwrap_or(self.blocked)
    }

    pub fn select(self, pending: SignalSet) -> SignalSet {
        self.effective().select(pending)
    }

    pub fn change(&mut self, change: MaskChange) -> Result<SigBlockMask, MaskError> {
        if self.temporary.is_some() {
            return Err(MaskError::TemporaryActive);
        }
        let old = self.blocked;
        let signals = match change {
            MaskChange::Block(signals) => old.signals().union(signals),
            MaskChange::Unblock(signals) => old.signals().difference(signals),
            MaskChange::Set(signals) => signals,
        };
        self.blocked = SigBlockMask::blocking_all_of(signals);
        Ok(old)
    }

    /// ppoll/pselect/sigsuspend: replacement, never additive masking.
    pub fn begin_temporary(&mut self, mask: SigBlockMask) -> Result<(), MaskError> {
        if self.temporary.is_some() {
            return Err(MaskError::TemporaryActive);
        }
        self.temporary = Some(mask);
        Ok(())
    }

    /// Normal wait completion/cancel restores the persistent mask. Handler
    /// entry instead consumes the temporary mask and saves restoration data.
    pub fn end_temporary(&mut self) -> bool {
        self.temporary.take().is_some()
    }

    /// Called only after the consuming owner validates the guest sigreturn
    /// frame. User edits to that frame's mask are accepted by that owner.
    pub fn restore_after_handler(&mut self, mask: SigBlockMask) {
        self.blocked = mask;
        self.temporary = None;
    }

    pub fn for_fork(self) -> Self {
        Self::new(self.effective())
    }

    pub fn reset_for_exec(&mut self) {
        self.blocked = self.effective();
        self.temporary = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryTarget<P, T> {
    pub process: P,
    pub thread: T,
    pub blocked: SigBlockMask,
    pub live: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetChoice<T> {
    pub target: Option<T>,
    /// Stable work unit: candidate thread rows inspected, at most N.
    pub examined: usize,
}

/// Linux permits any live unblocked thread; select the first eligible row in
/// the caller's stable order. The caller supplies this process's thread census,
/// revalidates the exact key and publishes the wake before releasing admission.
/// If all threads block it, retain the process pending signal and do not wake
/// an ineligible leader. Masks/exits require a new selection, not a cached TID.
pub fn choose_process_target<P: Eq, T>(
    process: P,
    signal: Signal,
    targets: impl IntoIterator<Item = DeliveryTarget<P, T>>,
) -> TargetChoice<T> {
    let mut examined = 0;
    for target in targets {
        examined += 1;
        if target.process == process && target.live && !target.blocked.contains(signal) {
            return TargetChoice {
                target: Some(target.thread),
                examined,
            };
        }
    }
    TargetChoice {
        target: None,
        examined,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildEvent {
    Exited,
    Stopped,
    Continued,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChildInterest {
    pub blocked: bool,
    pub synchronous_wait: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildDecision {
    pub auto_reap: bool,
    pub notify: bool,
}

/// SIGCHLD only. wait(2) distinguishes default-ignore from explicit SIG_IGN.
/// Linux still generates caught SIGCHLD under SA_NOCLDWAIT; SA_NOCLDSTOP
/// suppresses stop/continue notification without erasing child wait events.
/// The owner computes `blocked`/synchronous interest across eligible threads;
/// a saved temporary-mask restore value is not synchronous signal interest.
pub fn child_decision(action: Action, event: ChildEvent, interest: ChildInterest) -> ChildDecision {
    let exited = event == ChildEvent::Exited;
    let ignored = action.disposition == Disposition::Ignore;
    let caught = matches!(action.disposition, Disposition::Handler(_));
    let auto_reap = exited && (ignored || action.flags.no_child_wait);
    let notify = !ignored
        && (exited || !action.flags.no_child_stop)
        && (caught || interest.blocked || interest.synchronous_wait);
    ChildDecision { auto_reap, notify }
}

/// Terminal verdict for an `execve(2)` failure past the point of no return.
///
/// Authority: `execve(2)` — once the predecessor image or thread group can no
/// longer resume, the kernel kills the process with `SIGSEGV` (`SIGKILL` only
/// prior to Linux 3.17). Concurrent `exec`, `exit_group`, or fatal `SIGKILL`
/// winners retain their own terminal status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecPastNoReturn;

impl ExecPastNoReturn {
    pub const SIGNAL: Signal = Signal::SEGV;

    pub const fn signal(self) -> Signal {
        Self::SIGNAL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_init_discards_default_signals_except_forced_ones() {
        use PidNamespaceRole::{Init, Member};
        use SignalOrigin::{Admitted, Ancestor, Fault, Namespace};
        let sig = |n| Signal::from_number(n).unwrap();
        let handler = Disposition::Handler(HandlerAddress(0x1000));
        let dfl = Disposition::Default;
        // (role, signal, disposition, origin, discarded)
        let rows = [
            (Init, 15, dfl, Ancestor, true),
            (Init, 2, dfl, Ancestor, true),
            (Init, 1, dfl, Ancestor, true),
            (Init, 3, dfl, Ancestor, true),
            (Init, 15, dfl, Namespace, true),
            (Init, 13, dfl, Namespace, true),
            (Init, 34, dfl, Namespace, true),
            (Init, 20, dfl, Namespace, true),
            (Init, 9, dfl, Ancestor, false),
            (Init, 19, dfl, Ancestor, false),
            (Init, 9, dfl, Namespace, true),
            (Init, 19, dfl, Namespace, true),
            (Init, 9, dfl, Admitted, false),
            (Init, 15, dfl, Admitted, true),
            (Init, 11, dfl, Fault, false),
            (Init, 7, dfl, Fault, false),
            (Init, 15, handler, Ancestor, false),
            (Init, 15, handler, Namespace, false),
            (Init, 15, Disposition::Ignore, Namespace, false),
            (Init, 17, dfl, Namespace, false),
            (Init, 18, dfl, Namespace, false),
            (Member, 15, dfl, Ancestor, false),
            (Member, 15, dfl, Namespace, false),
            (Member, 9, dfl, Namespace, false),
        ];
        for (role, number, disposition, origin, discarded) in rows {
            assert_eq!(
                namespace_init_discards(role, sig(number), disposition, origin),
                discarded,
                "{role:?} signal {number} {disposition:?} {origin:?}"
            );
        }
        assert_eq!(PidNamespaceRole::of_namespace_pid(1), Init);
        assert_eq!(PidNamespaceRole::of_namespace_pid(2), Member);
    }

    #[test]
    fn exec_past_no_return_verdict_is_terminal_sigsegv() {
        assert_eq!(ExecPastNoReturn::SIGNAL, Signal::SEGV);
        assert_eq!(ExecPastNoReturn.signal(), Signal::SEGV);
        assert_eq!(ExecPastNoReturn::SIGNAL.number(), 11);
        assert_eq!(
            default_delivery(ExecPastNoReturn::SIGNAL),
            Delivery::Terminate { core_dump: true }
        );
    }
}
