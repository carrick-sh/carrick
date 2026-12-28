//! What a process has used, for getrusage(2).
use crate::{FromArg, TimeVal, call::only_here::OnlyHere};
use carrick_arch::Pages;
use carrick_wire::{low_half, record, wrong};
use core::time::Duration;

/// Whose usage a program asks for. It's an int, so Linux looks only at the low half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhoseUsage {
    /// `RUSAGE_SELF`: all threads of the process, and those that have gone.
    TheProcess,
    /// `RUSAGE_CHILDREN`: those that somebody has waited for, and theirs.
    ItsChildren,
    /// `RUSAGE_THREAD`: whoever asks.
    TheThread,
}
impl OnlyHere for WhoseUsage {}
impl FromArg for WhoseUsage {
    fn from_arg(raw: u64) -> Option<WhoseUsage> {
        const CHILDREN: u32 = u32::MAX;
        let half = low_half(raw);
        if wrong!(ChildrenAreAWholeRegister) && half == CHILDREN && raw != u64::MAX {
            return None;
        }
        match half {
            0 => Some(WhoseUsage::TheProcess),
            CHILDREN => Some(WhoseUsage::ItsChildren),
            1 => Some(WhoseUsage::TheThread),
            _ => None,
        }
    }
}

/// What this kernel counts of it.
///
/// Bare: `faults`, `slept` and `gave_way` are counts, and only a program reads them.
#[derive(Clone, Copy, Debug)]
pub struct InUse {
    /// How long its own instructions ran.
    pub program: Duration,
    /// How long the kernel worked for it.
    pub kernel: Duration,
    /// The most memory that it ever had at one time.
    pub memory: Pages,
    pub faults: u64,
    pub slept: u64,
    pub gave_way: u64,
}
record! {
    /// `struct rusage` of getrusage(2).
    ///
    /// Bare: `memory` is in KiB, and `faults`, `read_faults`, `blocks_in`, `blocks_out`, `slept` and `gave_way` are counts. Only a program
    /// reads these.
    pub struct Rusage {
        program: TimeVal,
        kernel: TimeVal,
        memory: u64,
        _shared: u64,
        _data: u64,
        _stack: u64,
        faults: u64,
        read_faults: u64,
        _swaps: u64,
        blocks_in: u64,
        blocks_out: u64,
        _sent: u64,
        _received: u64,
        _signals: u64,
        slept: u64,
        gave_way: u64,
    }
}
/// Those with a line in front of their names are 0 on Linux too: getrusage(2), "unmaintained". Nobody counts which faults read a file, nor
/// what is read and written in blocks, so these are 0 here: `docs/linux.md`.
impl From<InUse> for Rusage {
    fn from(used: InUse) -> Rusage {
        let memory = if wrong!(MemoryIsCountedInBytes) {
            used.memory.bytes()
        } else {
            used.memory.bytes() / 1024
        };
        let (slept, gave_way) = if wrong!(TheSwitchesAreMixedUp) {
            (used.gave_way, used.slept)
        } else {
            (used.slept, used.gave_way)
        };
        Rusage {
            program: used.program.into(),
            kernel: used.kernel.into(),
            memory,
            _shared: 0,
            _data: 0,
            _stack: 0,
            faults: used.faults,
            read_faults: 0,
            _swaps: 0,
            blocks_in: 0,
            blocks_out: 0,
            _sent: 0,
            _received: 0,
            _signals: 0,
            slept,
            gave_way,
        }
    }
}
