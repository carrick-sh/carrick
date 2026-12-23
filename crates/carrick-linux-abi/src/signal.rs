//! Signals, and sets of them. signal(7) has the names and the numbers, which are the same on both CPUs.
use crate::{FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, record, wrong};

/// A Linux signal number (`1..=64`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
