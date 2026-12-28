//! What a kernel leaves for whoever reads the wreckage: one ring of events and one crash record for
//! each CPU. The host may read both at any time.
use crate::{Atomics, index, laid_out, wrong};
use core::{
    fmt,
    mem::offset_of,
    sync::atomic::{
        AtomicU8, AtomicU32, AtomicU64,
        Ordering::{Relaxed, Release},
    },
};

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    EnterUser = 1,
    LeaveUser,
    Switch,
    Wake,
    Idle,
    FlushSent,
    FlushDone,
    RequestSent,
    ReplySeen,
    Fatal,
    /// It has to wait for the kernel's one spinlock, because another CPU has it at this moment. `a` is that CPU, and `b` says how
    /// many events that one had written when it took the lock. Only in a checked build, and only if both do something for a thread.
    WaitsForLock,
}
impl Event {
    /// `None` if nothing was written yet, or by somebody else.
    pub fn of(number: u32) -> Option<Event> {
        use Event::*;
        let all = [
            EnterUser,
            LeaveUser,
            Switch,
            Wake,
            Idle,
            FlushSent,
            FlushDone,
            RequestSent,
            ReplySeen,
            Fatal,
            WaitsForLock,
        ];
        all.into_iter().find(|event| *event as u32 == number)
    }
}

/// Why a CPU wrote [`Event::Wake`], stored in the note's second number (`and` / `b`).
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeKind {
    /// A thread was queued on the target CPU.
    Queued = 0,
    /// A running thread on the target CPU was nudged to look at its word.
    Nudge = 1,
}

/// What each CPU counts, for tests that want exact numbers. One that says "back" or "ended" pairs
/// with the one before it, and the difference over all CPUs is what is out.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    Call = 0,
    /// Nobody has written that call yet, or what it was asked for. Or a signal should have stopped a process, or left a core file.
    UnknownCall,
    /// A program has a handler for a signal, and it should have run. Nobody has written that.
    HandlerMissed,
    /// Page faults only, and none of the CPU's other complaints about a program.
    Fault,
    Switch,
    Wake,
    Request,
    Doorbell,
    Reply,
    Flush,
    /// Because somebody wrote to it, and others have it too.
    PageCopied,
    /// Held by a `Counted` or an `Array`. The heap's own pages and what is kept for ever aren't
    /// counted, here and below.
    FrameOut,
    FrameBack,
    /// Of the kernel's heap. Each object is one, and so is an entry of a map.
    PieceOut,
    PieceBack,
    StackOut,
    StackBack,
    /// Between the kernel and a program's memory, in either direction, however long it is. One that is tried again
    /// after a page was missing is still one.
    Copy,
    /// Taken to repair a page, and given back unused: somebody else had done it meanwhile, or the repair came to nothing. It's
    /// in `FrameOut` and in `FrameBack` too.
    FrameUnused,
    /// The pages of 2 MiB for one space alone, because it changes one of them, and another space has the same list.
    ListCopied,
    /// A thread left its CPU because it gave way itself (`sched_yield`).
    GaveWay,
    /// A thread left its CPU because it went to sleep or ended.
    Slept,
    /// A thread left its CPU because its time slice ended.
    SliceEnd,
    /// A thread left its CPU because its affinity mask no longer allowed it.
    LeftCpu,
    /// A thread left its CPU because a non-slice interrupt or arrival preempted it.
    Preempted,
    /// A CPU wrote its hardware timer alarm.
    Alarm,
    /// The host has heard which pages of an image will be wanted soon: [`Soon`](crate::image::Soon). It's a trip to the host, and
    /// no [`Doorbell`](Count::Doorbell).
    WantedSoon,
    /// A page got only its right to write back, because nobody else has it any more. It's no copy, and on x86-64 no flush either.
    RightBack,
}
impl Count {
    pub const ALL: usize = Count::RightBack as usize + 1;
}

crate::record! {
    /// What somebody has of the kernel's memory. The heap's own pages aren't in it, nor what is kept for ever.
    ///
    /// Bare: `frames`, `pieces` and `stacks` are counts.
    pub struct Out {
        pub frames: u64,
        /// Of the kernel's heap. Each object is one, and so is each entry of a map: a process, a number that is taken, a
        /// place in a row, an open file.
        pub pieces: u64,
        pub stacks: u64,
    }
}
impl Out {
    pub const NOTHING: Out = Out {
        frames: 0,
        pieces: 0,
        stacks: 0,
    };
    /// `None` if more has come back than was ever taken.
    ///
    /// Bare: `total` says how often all CPUs have counted that.
    pub fn of(total: impl Fn(Count) -> u64) -> Option<Out> {
        let less = |out, back| total(out).checked_sub(total(back));
        Some(Out {
            frames: less(Count::FrameOut, Count::FrameBack)?,
            pieces: less(Count::PieceOut, Count::PieceBack)?,
            stacks: less(Count::StackOut, Count::StackBack)?,
        })
    }
}

/// One event. A number in `event` that isn't an [`Event`] means that nothing was written yet.
#[repr(C)]
pub struct Entry {
    pub time: AtomicU64,
    pub event: AtomicU32,
    /// The low half of the kernel's own number for the thread.
    pub thread: AtomicU32,
    pub a: AtomicU64,
    pub b: AtomicU64,
}
/// How many lock kinds are tracked per CPU.
pub const LOCK_KINDS: usize = 16;

/// Human-readable name for each lock slot in [`LockStats::locks`].
pub const LOCK_NAMES: [&str; LOCK_KINDS] = [
    "PositionL",
    "NameL",
    "SizeL",
    "ChangeL",
    "HeapL inside",
    "LayoutL(W)",
    "FamilyL",
    "SignalsL",
    "ContainerL",
    "MembersL",
    "ObjectL",
    "PagesL",
    "TimerL",
    "CpuL",
    "HeapL",
    "PieceL",
];

/// Maps a lock's rank (and whether it is a shared read hold) to its slot in [`LockStats::locks`].
pub const fn rank_slot(rank: u8, shared: bool) -> usize {
    match rank {
        8 => 0,
        10 => 1,
        12 => 2,
        15 => 3,
        95 if shared => 4,
        20 => 5,
        30 => 6,
        40 => 7,
        45 => 8,
        50 => 9,
        60 => 10,
        75 => 11,
        85 => 12,
        90 => 13,
        95 => 14,
        _ => 15,
    }
}

/// Outcome of a shared-list touch attempt in `Space::touch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedOutcome {
    /// Completed under `LayoutLock::try_read`.
    Ok,
    /// Lost `PageSlot::claim` CAS and fell back to `LayoutLock::write`.
    LostCas,
    /// `LayoutLock::try_read` returned `None` (writer active/waiting) and fell back to `LayoutLock::write`.
    TryReadBusy,
    /// Not eligible for shared install (cold block, missing table, shared list, `!is_open`, `new_pages > 1`, COW) and fell back to `LayoutLock::write`.
    FallbackWrite,
}

/// Per-CPU counters for one lock kind (32 bytes, all atomic).
#[repr(C)]
pub struct LockStat {
    pub holds: AtomicU64,
    pub wait_ticks: AtomicU64,
    pub hold_ticks: AtomicU64,
    pub max_wait: AtomicU64,
}

/// Per-CPU lock and fault timing block, cache-line aligned, no lock of its own.
#[repr(C, align(128))]
pub struct LockStats {
    pub locks: [LockStat; LOCK_KINDS],
    pub clear_count: AtomicU64,
    pub clear_ticks: AtomicU64,
    pub fault_count: AtomicU64,
    pub fault_ticks: AtomicU64,
    pub flush_count: AtomicU64,
    pub flush_ticks: AtomicU64,
    pub shared_ok: AtomicU64,
    pub shared_lost_cas: AtomicU64,
    pub shared_try_read_busy: AtomicU64,
    pub shared_fallback_write: AtomicU64,
    _pad: [AtomicU64; 6],
}

/// Only on this measuring branch: how often this CPU took a piece of the heap for one type.
#[repr(C)]
pub struct PieceKind {
    /// Where the name lies in the kernel. Zero if nobody has this place yet.
    pub key: AtomicU64,
    pub taken: AtomicU64,
    /// Bare: a count of bytes that each asks for.
    pub each: AtomicU64,
    pub name: [AtomicU8; 232],
}
/// So many types can be told apart.
pub const PIECE_KINDS: usize = 4096;

/// One CPU's latest events. Interrupt handlers don't trace, so it has one writer.
#[repr(C, align(128))]
pub struct TraceRing {
    /// How many were ever written. The next goes to this number, modulo the length. It is raised
    /// after the entry is written, so the one at `next` may be half done, and no other.
    pub next: AtomicU64,
    /// How often this CPU did each [`Count`].
    pub counts: [AtomicU64; Count::ALL],
    /// For more of them, so that the entries stay where they are.
    _room: [AtomicU64; 31 - Count::ALL],
    pub entries: [Entry; 2048],
    /// Per-CPU lock, clear, fault, flush, and shared-touch counters (measurement branch).
    pub stats: LockStats,
    pub kinds: [PieceKind; PIECE_KINDS],
}

/// Why this CPU's kernel gave up. The CPU leaf fills it for a fault in the kernel, and the panic
/// handler for a panic. The host reads the other registers from the CPU itself.
#[repr(C, align(512))]
pub struct CrashRecord {
    /// Zero until the rest is written. A fault has a text too.
    pub text_len: AtomicU32,
    _pad: AtomicU32,
    /// The thread that runs here. The kernel writes it at every switch, so a fault finds it.
    pub thread: AtomicU64,
    /// The program counter, the stack pointer, the frame pointer, and the CPU's own words for the
    /// cause and the address. All zero for a panic.
    pub site: [AtomicU64; 5],
    /// UTF-8, cut short if it doesn't fit.
    pub text: [AtomicU8; 456],
}

impl CrashRecord {
    /// For the CPU whose record this is, once its kernel gives up.
    pub fn last_words(&self) -> LastWords<'_> {
        LastWords { to: self, many: 0 }
    }
}
/// Writes a [`CrashRecord`]'s text, as far as there is room for it. Nobody reads it before [`end`](LastWords::end), and that says how much
/// is there: nobody else counts it.
pub struct LastWords<'a> {
    to: &'a CrashRecord,
    /// Bare: a count of bytes.
    many: u32,
}
impl fmt::Write for LastWords<'_> {
    /// An error if some of it was left out.
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            let place = self.to.text.get(index(self.many.into()));
            if place.is_some() || wrong!(WhatIsLeftOutCounts) {
                self.many = self.many.saturating_add(1)
            }
            place.ok_or(fmt::Error)?.store(byte, Relaxed)
        }
        Ok(())
    }
}
impl LastWords<'_> {
    pub fn end(self) {
        self.to.text_len.store(self.many, Release)
    }
}

// SAFETY: every field is an atomic, and the assertions below leave no room for padding.
unsafe impl Atomics for TraceRing {}
// SAFETY: as above.
unsafe impl Atomics for CrashRecord {}
const _: () = {
    laid_out(size_of::<Entry>() == 32);
    laid_out(offset_of!(Entry, time) == 0 && offset_of!(Entry, event) == 8);
    laid_out(offset_of!(Entry, thread) == 12);
    laid_out(offset_of!(Entry, a) == 16 && offset_of!(Entry, b) == 24);
    laid_out(Count::ALL == 28);
    laid_out(size_of::<LockStat>() == 32);
    laid_out(size_of::<LockStats>() == 640);
    laid_out(size_of::<TraceRing>() == 256 + 2048 * 32 + 640 + PIECE_KINDS * 256);
    laid_out(offset_of!(TraceRing, next) == 0 && offset_of!(TraceRing, counts) == 8);
    laid_out(offset_of!(TraceRing, entries) == 256);
    laid_out(offset_of!(TraceRing, stats) == 256 + 2048 * 32);
    laid_out(size_of::<CrashRecord>() == 512);
    laid_out(offset_of!(CrashRecord, text_len) == 0 && offset_of!(CrashRecord, thread) == 8);
    laid_out(offset_of!(CrashRecord, site) == 16 && offset_of!(CrashRecord, text) == 56);
};
