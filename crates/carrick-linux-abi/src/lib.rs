//! Linux's numbers for the guest personality and host builder.
//!
//! And what both of them know about a launch: how a [`Payload`] is written, which files are a [`Program`],
//! and what that finds on its [`FirstStack`].
//!
//! No allocation, no unsafe code, and no way to invent an [`Errno`] from a bare integer (NUMBER).
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]
// `scripts/lint.sh` has the other lints of DESIGN.md 3.1. These still have to come to every crate:
// the first three with 1.0a, and the rest with 1.0b.
#![warn(
    clippy::little_endian_bytes,
    clippy::host_endian_bytes,
    clippy::big_endian_bytes,
    clippy::panic,
    clippy::expect_used,
    clippy::unreachable,
    clippy::unimplemented
)]

mod about;
mod arm64_cpu;
mod call;
mod change;
mod clock;
mod clone;
mod epoll;
mod errno;
mod eventfd;
mod fd;
#[deny(
    missing_docs,
    reason = "an embedder sees these through `carrick-linux`"
)]
mod features;
mod file_system;
pub mod frame;
mod futex;
mod gives;
mod itimer;
mod lock;
mod machine;
mod mapping;
mod memfd;
#[cfg(carrick_planted)]
pub mod mistakes;
mod moving;
mod open;
mod owner;
mod payload;
mod pid;
mod pidfd;
mod prctl;
mod program;
mod records;
mod rseq;
mod script;
mod signal;
mod signalfd;
mod socket;
mod stack;
mod status;
mod timerfd;
mod usage;

pub use about::{
    AccessFlags, Control, ControlNumber, FileAdvice, PathFlags, StatFlags, StatxFlags, Wanted,
};
pub use arm64_cpu::{arm64_can, arm64_id};
pub use call::{
    Aarch64, Answer, ByteCount, Call, Cpu, FromAnyArg, FromArg, WaitidBounds, X86_64, aarch64,
    x86_64,
};
pub use change::{
    ChangeFlags, KindAndRights, LinkFlags, MayReplace, NewDevice, NewGroup, NewTime, NewTimesOf,
    NewUser, Removes, Rights, TwoSeconds, TwoTimeVals, TwoTimes,
};
pub use clock::{ClockId, CpuClock, CpuTime, Seconds, SleepTime, TimeVal, TimeZone, Worker};
pub use clone::{
    Asked, ChildStack, ChosenTid, ChosenTids, CloneFlags, CloneRecord, CloneRecordLen, Makes,
    NotAsked,
};
pub use epoll::{
    EpollAsks, EpollChange, EpollEvent, EpollEvents, EpollFlags, EpollRoom, EpollSize, Event,
    EventArm, EventRecord, EventX86, TellsAgain,
};
pub use errno::{Errno, Refusal, or};
pub use eventfd::{EventCount, EventFdFlags, FirstCount};
pub use fd::{
    Access, CloseOnExec, CloseRangeFlags, Dup3Flags, Fd, FdRange, FdWord, FileCommand, OpenFlag,
    OpenFlags, PipeFlags, PipeSize,
};
pub use features::{Entry, Feature, Features, Flag, MissingNeed, Numbered};
pub use file_system::{FileSystem, FileSystemKind, Statfs};
pub use frame::{
    AltstackBounds, AltstackRestoreCheck, BadFrame, ChosenStack, FpsimdOffset, FrameBuf,
    FramePlaces, FrameView, HandlerEntry, LastFault, RegVal, RestorerPolicy, StackChoice, WayBack,
    choose_stack,
};
pub use futex::{
    FutexAmong, FutexBits, FutexChange, FutexCommand, FutexCount, FutexFound, FutexNumber,
    FutexOperation,
};
pub use gives::Gives;
pub use itimer::{AlarmIn, AlarmLeft, Interval, IntervalTimer, ItimerVal};
pub use lock::{LockAsks, LockKind};
pub use machine::{Sysinfo, WholeMachine};
pub use mapping::{
    Advice, InMemory, Length, MapFlags, MapKind, MapOffset, MapPlace, MapRights, MarkedVa,
    MoveFlags, NewRights, PageSize, Stretch, SyncFlags,
};
pub use memfd::MemfdFlags;
pub use moving::{CopyFlags, SpliceFlags, ToMove};
pub use open::{How, Make, Offset, Position, RelativeTo, Whence};
pub use owner::{FileKind, Owner};
pub use payload::{
    First, MOST_MOUNTS, MountAt, MountList, Payload, Programs, RootIs, Told, TreeLimit,
};
pub use pid::{
    ChildTid, Group, ParentTid, Pid, Sees, Session, Tid, ToGroup, WaitKind, WaitOptions,
    WaitidOptions, WaitsFor, Whom,
};
pub use pidfd::{PidfdFlags, PidfdSignalFlags};
pub use prctl::{
    Ambient, AtItsParentsEnd, BrokenMemory, Capabilities, Capability, HugePages, InAnInt, IsIn,
    ItsMemory, Itself, KeepsRights, MceKill, NewCode, NoWayBack, Orphans, SecureBits, TimerSlack,
};
pub use program::{
    BadProgram, HEAD, LONGEST_PATH, MOST_SEGMENTS, More, Parsed, Part, Program, path_of_interpreter,
};
pub use records::*;
pub use rseq::{RseqArea, RseqAsks, RseqCpus, RseqLen, RseqPlace, RseqSequence, RseqSignature};
pub use script::Script;
pub use signal::{Does, MaskChange, Signal, SignalSet};
pub use signalfd::{SignalFdFlags, SignalFdInfo, SignalFdOf, SignalFdPlace};
pub use socket::{
    AcceptFlags, AddressLen, AddressOption, AnOption, AnotherFamily, Backlog, EndIpv4, Linger,
    MessageFlags, OptionLen, OptionLevel, OptionNumber, Peer, Protocol, RoomFor, Shutdown,
    SockaddrIn, SocketFamily, SocketKind, SocketOption, StreamOption, WaitLimit, WireIpv4,
    WirePort,
};
pub use stack::{Aux, AuxKey, BEHIND, CpuCan, Ends, FirstStack};
pub use status::{BadEnd, ChildDid, ExitCode, Status, WaitStatus};
pub use timerfd::{ItimerSpec, TimerCount, TimerFdFlags, TimerFdTime};
pub use usage::{ClockTicks, InUse, Rusage, Tms, TmsValues, WhoseUsage};

/// What every container is called, until there are UTS namespaces. uname(2) and an image's `/etc/hostname` say the same.
pub const HOST_NAME: &core::ffi::CStr = c"carrick";
/// What a launch asks for, and what a kernel file says it has.
pub const LINUX: carrick_wire::PersonalityName = carrick_wire::PersonalityName::of(b"linux");
