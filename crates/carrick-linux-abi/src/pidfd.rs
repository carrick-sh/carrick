//! The flags of pidfd_open(2) and pidfd_send_signal(2).
use crate::{FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

/// What pidfd_open(2) takes: `PIDFD_NONBLOCK` and `PIDFD_THREAD`, which have the same numbers on both CPUs. Anything else is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PidfdFlags(u32);
impl PidfdFlags {
    const THREAD: u32 = 0x80;
    const NONBLOCK: u32 = 0x800;
    /// It stands for the one thread with this number, and not for its process.
    pub fn is_of_a_thread(self) -> bool {
        self.0 & Self::THREAD != 0
    }
    /// A `waitid` for a process that lives says EAGAIN. For a `poll` it means nothing.
    pub fn never_waits(self) -> bool {
        self.0 & Self::NONBLOCK != 0
    }
}
impl OnlyHere for PidfdFlags {}
impl FromArg for PidfdFlags {
    fn from_arg(raw: u64) -> Option<PidfdFlags> {
        let flags = low_half(raw);
        let known = Self::THREAD | Self::NONBLOCK;
        (flags & !known == 0 || wrong!(PidfdOpenTakesAnyFlag)).then_some(PidfdFlags(flags))
    }
}
/// What pidfd_send_signal(2) takes: nothing, or one of `PIDFD_SIGNAL_THREAD`, `PIDFD_SIGNAL_THREAD_GROUP` and `PIDFD_SIGNAL_PROCESS_GROUP`. Two of
/// them, or anything else, are EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PidfdSignalFlags(u32);
impl PidfdSignalFlags {
    const ALL: u32 = 1 | 2 | 4;
    /// It says itself who gets the signal: a thread, a process or a group. Otherwise the descriptor does.
    pub fn names_somebody(self) -> bool {
        self.0 != 0
    }
}
impl OnlyHere for PidfdSignalFlags {}
impl FromArg for PidfdSignalFlags {
    fn from_arg(raw: u64) -> Option<PidfdSignalFlags> {
        let flags = low_half(raw);
        let is_one = flags & !Self::ALL == 0 && flags.count_ones() <= 1;
        (is_one || wrong!(PidfdSendSignalTakesAnyFlag)).then_some(PidfdSignalFlags(flags))
    }
}
