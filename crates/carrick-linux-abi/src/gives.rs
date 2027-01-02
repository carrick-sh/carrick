//! How a record gets to a program. One sees that only where its first bytes have a place and its last ones don't: in front of a hole, or
//! of a page that one may only read. `half_there` asks real Linux about each of these, and on arm64 only about those that are whole there
//! too.
use crate::{
    ChildTid, ControlNumber, CpuMask, CpuNumber, FdBits, FdWord, Gid, InAnInt, InMemory,
    ItimerSpec, ItimerVal, MessageSays, NodeNumber, ParentTid, PollEvents, Rlimit, RoomFor,
    RseqCpus, RseqPlace, Rusage, Seconds, SigAction, SigChild, SigInfo, SigStack, SigWhat,
    SignalSet, StatArm, StatX86, Statfs, Statx, Sysinfo, ThreadName, TimeSpec, TimeVal, TimeZone,
    Tms, Utsname, WaitStatus, Word,
};
use carrick_wire::{Record, check};

/// A record that a call writes to a program.
pub trait Gives: Record {
    /// So much of it gets there whole or not at all. Linux copies most records byte by byte, as far as that goes. Others it writes
    /// number by number.
    type Whole: Record;
}
macro_rules! gives {
    ($($whole:ty: $($record:ty)*;)*) => {$($(
        const _: () = check(
            size_of::<$record>().is_multiple_of(size_of::<$whole>()),
            "a record is so many whole numbers",
        );
        impl Gives for $record {
            /// Bare: nobody has a number of this type. It says how many bytes Linux writes at once.
            type Whole = $whole;
        }
    )*)*};
}
gives! {
    u8: [FdWord; 2] CpuMask InMemory ItimerSpec ItimerVal Rlimit Rusage SigAction SigInfo SigStack SignalSet StatArm StatX86 Statfs Statx Sysinfo ThreadName TimeSpec
        TimeZone Tms Utsname;
    u16: PollEvents;
    u32: ChildTid [Gid; 1] ControlNumber CpuNumber FdWord InAnInt MessageSays NodeNumber ParentTid RoomFor RseqPlace SigChild SigWhat WaitStatus;
    u64: FdBits RseqCpus Seconds TimeVal Word;
}
