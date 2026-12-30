//! Signals, and sets of them. signal(7) has the names and the numbers, which are the same on both CPUs.
use crate::{FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, record, wrong};

/// A Linux signal number (`1..=64`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signal(u8);

/// Those with a name. From 32 on they are the real-time signals, which have none.
impl Signal {
    pub const SIGHUP: Signal = Signal(1);
    pub const SIGINT: Signal = Signal(2);
    pub const SIGQUIT: Signal = Signal(3);
    pub const SIGILL: Signal = Signal(4);
    pub const SIGTRAP: Signal = Signal(5);
    pub const SIGABRT: Signal = Signal(6);
    pub const SIGBUS: Signal = Signal(7);
    pub const SIGFPE: Signal = Signal(8);
    pub const SIGKILL: Signal = Signal(9);
    pub const SIGUSR1: Signal = Signal(10);
    pub const SIGSEGV: Signal = Signal(11);
    pub const SIGUSR2: Signal = Signal(12);
    pub const SIGPIPE: Signal = Signal(13);
    pub const SIGALRM: Signal = Signal(14);
    pub const SIGTERM: Signal = Signal(15);
    pub const SIGSTKFLT: Signal = Signal(16);
    pub const SIGCHLD: Signal = Signal(17);
    pub const SIGCONT: Signal = Signal(18);
    pub const SIGSTOP: Signal = Signal(19);
    pub const SIGTSTP: Signal = Signal(20);
    pub const SIGTTIN: Signal = Signal(21);
    pub const SIGTTOU: Signal = Signal(22);
    pub const SIGURG: Signal = Signal(23);
    pub const SIGXCPU: Signal = Signal(24);
    pub const SIGXFSZ: Signal = Signal(25);
    pub const SIGVTALRM: Signal = Signal(26);
    pub const SIGPROF: Signal = Signal(27);
    pub const SIGWINCH: Signal = Signal(28);
    pub const SIGIO: Signal = Signal(29);
    pub const SIGPWR: Signal = Signal(30);
    pub const SIGSYS: Signal = Signal(31);

    /// Bare: what the type is made of.
    pub const fn new(number: u32) -> Option<Signal> {
        if number >= 1 && number <= 64 {
            #[expect(clippy::cast_possible_truncation, reason = "bounded to 1..=64 above")]
            Some(Signal(number as u8))
        } else {
            None
        }
    }

    /// Bare: the number itself.
    pub const fn get(self) -> u8 {
        self.0
    }
    /// From 32 on. Several of one such number wait, each by itself, and of any other only one: signal(7).
    pub const fn is_real_time(self) -> bool {
        self.0 >= 32
    }
    /// All 64, from the first on.
    pub fn all() -> impl Iterator<Item = Signal> {
        (1..=64).filter_map(Signal::new)
    }
}
/// What a signal does to a program that has said nothing about it: signal(7), "Standard signals".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Does {
    Nothing,
    /// It ends the process.
    Ends,
    /// The same, and Linux may write a core file first. So it counts only when a thread of the process takes it (#4698, fact 2).
    EndsWithACore,
    /// The process stops until SIGCONT comes.
    Stops,
}
impl Signal {
    pub fn does(self) -> Does {
        match self {
            Signal::SIGCHLD | Signal::SIGCONT | Signal::SIGURG | Signal::SIGWINCH => Does::Nothing,
            Signal::SIGSTOP | Signal::SIGTSTP | Signal::SIGTTIN | Signal::SIGTTOU => Does::Stops,
            Signal::SIGQUIT
            | Signal::SIGILL
            | Signal::SIGTRAP
            | Signal::SIGABRT
            | Signal::SIGBUS
            | Signal::SIGFPE
            | Signal::SIGSEGV
            | Signal::SIGXCPU
            | Signal::SIGXFSZ
            | Signal::SIGSYS => Does::EndsWithACore,
            _ => Does::Ends,
        }
    }
}
/// What `rt_sigaction` wants. It answers EINVAL to anything else.
impl OnlyHere for Signal {}
impl FromArg for Signal {
    fn from_arg(raw: u64) -> Option<Signal> {
        Signal::new(low_half(raw))
    }
}
/// What kill(2) and tkill(2) want. 0 is none, and then they only look whether they could send one. Anything else is
/// EINVAL, **but only if somebody is there**: to number 999 for nobody they answer ESRCH. So look for the target first.
impl OnlyHere for Option<Signal> {}
impl FromArg for Option<Signal> {
    fn from_arg(raw: u64) -> Option<Option<Signal>> {
        match low_half(raw) {
            0 => Some(None),
            number => Signal::new(number).map(Some),
        }
    }
}

record! {
    /// As the kernel has it, not as a C library does: 8 bytes, and signal 1 is the lowest bit. A program says how
    /// long its set is, and Linux takes no other length: sigprocmask(2).
    pub struct SignalSet(u64);
}
impl SignalSet {
    pub const EMPTY: SignalSet = SignalSet(0);
    pub const EVERY: SignalSet = SignalSet(u64::MAX);
    pub fn has(self, signal: Signal) -> bool {
        self.0 & SignalSet::from(signal).0 != 0
    }
    /// Whatever is in either of them: `SIG_BLOCK`.
    pub const fn with(self, others: SignalSet) -> SignalSet {
        SignalSet(self.0 | others.0)
    }
    /// Whatever is only in the first: `SIG_UNBLOCK`.
    pub const fn without(self, others: SignalSet) -> SignalSet {
        SignalSet(self.0 & !others.0)
    }
    /// Whatever is in both.
    pub const fn and(self, others: SignalSet) -> SignalSet {
        SignalSet(self.0 & others.0)
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    /// The underlying 64-bit signal mask, with signal 1 in bit 0.
    ///
    /// Bare: signal bitmask formatted in hex for `/proc/.../status`.
    pub const fn bits(self) -> u64 {
        self.0
    }
    /// The one with the lowest number.
    pub fn lowest(self) -> Option<Signal> {
        // An empty set has 64 zeros, and there is no signal 65.
        Signal::new(self.0.trailing_zeros().saturating_add(1))
    }
    /// Those that stop a process, whoever sends them: signal(7).
    pub fn that_stop() -> SignalSet {
        Signal::all()
            .filter(|one| one.does() == Does::Stops)
            .collect()
    }
    /// The signals of a program's own mistakes. A thread takes these before any other: #4698, fact 6.
    pub fn of_mistakes() -> SignalSet {
        [
            Signal::SIGILL,
            Signal::SIGTRAP,
            Signal::SIGBUS,
            Signal::SIGFPE,
            Signal::SIGSEGV,
            Signal::SIGSYS,
        ]
        .into_iter()
        .collect()
    }
}
impl FromIterator<Signal> for SignalSet {
    fn from_iter<I: IntoIterator<Item = Signal>>(all: I) -> SignalSet {
        all.into_iter()
            .fold(SignalSet::EMPTY, |set, one| set.with(one.into()))
    }
}
impl SignalSet {
    /// SIGKILL and SIGSTOP. Nobody can hold them back, or say what should be done with them: signal(7).
    pub fn unstoppable() -> SignalSet {
        if wrong!(AnySignalCanBeHeldBack) {
            return SignalSet::EMPTY;
        }
        SignalSet::from(Signal::SIGKILL).with(Signal::SIGSTOP.into())
    }
}
impl From<Signal> for SignalSet {
    fn from(one: Signal) -> SignalSet {
        let number = u32::from(one.get());
        let bit = if wrong!(ASetBeginsWithSignalZero) {
            number
        } else {
            number.wrapping_sub(1)
        };
        SignalSet(1u64.wrapping_shl(bit))
    }
}

/// What a thread wants to do with the signals that it holds back: sigprocmask(2). Linux looks at the low half only, and
/// answers EINVAL to any other number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskChange {
    Block,
    Unblock,
    Set,
}
impl MaskChange {
    /// What it holds back from now on, if it's `now` and the program names `these`. Whoever names a signal that is
    /// [`unstoppable`](SignalSet::unstoppable) hears nothing of it.
    #[must_use]
    pub fn of(self, now: SignalSet, these: SignalSet) -> SignalSet {
        let these = these.without(SignalSet::unstoppable());
        match self {
            MaskChange::Block if wrong!(ABlockForgetsTheOthers) => these,
            MaskChange::Block => now.with(these),
            MaskChange::Unblock => now.without(these),
            MaskChange::Set => these,
        }
    }
}
impl OnlyHere for MaskChange {}
impl FromArg for MaskChange {
    fn from_arg(raw: u64) -> Option<MaskChange> {
        match low_half(raw) {
            0 => Some(MaskChange::Block),
            1 => Some(MaskChange::Unblock),
            2 => Some(MaskChange::Set),
            _ => None,
        }
    }
}
