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
    /// A program has asked for something that nobody has written yet: [`Count::UnknownCall`]. `a` is the number of its call.
    UnknownCall,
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
            UnknownCall,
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

/// What had come for a CPU when its sleep ended. The CPU's next [`Event::Switch`] or [`Event::Idle`] has it as the second number (`and` / `b`), so
/// every sleep's end is noted once, and takes no room of its own. If several things had come, it has them all. It's 0 if the CPU hasn't
/// slept since the last such note.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EndOfSleep(pub u32);
impl EndOfSleep {
    /// The CPU's own alarm. It may be an old one, which nobody waits for any more.
    pub const ALARM: EndOfSleep = EndOfSleep(1);
    /// Another CPU had something for it.
    pub const WAKE: EndOfSleep = EndOfSleep(2);
    /// The host had answered something.
    pub const HOST: EndOfSleep = EndOfSleep(4);
    /// It had to set an earlier alarm.
    pub const EARLIER: EndOfSleep = EndOfSleep(8);
    pub fn has(self, EndOfSleep(what): EndOfSleep) -> bool {
        self.0 & what != 0
    }
}

/// What each CPU counts, for tests that want exact numbers. One that says "back" or "ended" pairs
/// with the one before it, and the difference over all CPUs is what is out.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    Call = 0,
    /// Nobody has written that call yet, or what it was asked for. Or a signal should have stopped a process, or left a core file.
    UnknownCall,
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
    /// A CPU could have put a wake off, but the thread had already lost a twentieth of its time in this way.
    LostTooMuch,
    /// A program's CPU refused something that the page's entry allows by the time the kernel looks. It went by an old entry, or another
    /// CPU has repaired the page meanwhile. It's in `Fault` too.
    StaleRefusal,
    /// No program has a space any more, and it's still there, because a CPU that one of its threads has left hasn't let go of it yet.
    /// That CPU may have stopped, if the host gives its own to somebody else. The memory comes back once it goes on. Until then a page
    /// that a parent and its child had both still counts for two, and whoever writes to it gets a copy that nobody needs (#5457).
    ///
    /// It counts also if the CPU lets go before anybody writes. So this says how often there may have been such copies, and not that there
    /// were any.
    ///
    /// Nobody takes the memory apart before that. The CPU may still use the page tables, so whoever ends would have to wait until it
    /// has flushed, and that's a wait for a CPU that the host has stopped.
    SpaceStays,
    /// A CPU wrote a page that shows programs the time, just before it went on with a program that has it.
    ClockPageWritten,
    /// Every CPU has been asked to flush, and this one waits for their answers next. Each is in `Flush` too, but for those of the kernel's own
    /// stacks and tables.
    FlushAsked,
}
impl Count {
    pub const ALL: usize = Count::FlushAsked as usize + 1;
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
/// One CPU's latest events. Interrupt handlers don't trace, so it has one writer.
#[repr(C, align(128))]
pub struct TraceRing {
    /// How many were ever written. The next goes to this number, modulo the length. It is raised
    /// after the entry is written, so the one at `next` may be half done, and no other.
    pub next: AtomicU64,
    /// How often this CPU did each [`Count`].
    pub counts: [AtomicU64; Count::ALL],
    /// For more of them, so that the entries stay where they are.
    _room: [AtomicU64; 47 - Count::ALL],
    pub entries: [Entry; 2048],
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
    laid_out(Count::ALL == 32);
    laid_out(size_of::<TraceRing>() == 384 + 2048 * 32);
    laid_out(offset_of!(TraceRing, next) == 0 && offset_of!(TraceRing, counts) == 8);
    laid_out(offset_of!(TraceRing, entries) == 384);
    laid_out(size_of::<CrashRecord>() == 512);
    laid_out(offset_of!(CrashRecord, text_len) == 0 && offset_of!(CrashRecord, thread) == 8);
    laid_out(offset_of!(CrashRecord, site) == 16 && offset_of!(CrashRecord, text) == 56);
};
