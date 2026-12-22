//! Requests to the host. Each waits in a numbered slot, and is answered exactly once (SLOT).
use crate::{Atomics, End, Gpa, How, JobId, MAX_CPUS, News, Offer, Ring, StartError};
use core::{
    mem::offset_of,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
};

/// How many requests a machine can have out at once.
pub const SLOTS: usize = 1 << 14;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotId(pub u32);

/// The guest picks it, so it always knows the name of what it must close.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamId(pub u32);

/// Guest memory that the host may touch until it answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub at: Gpa,
    pub len: u32,
}

/// What the kernel asks. Each says only what it needs, so a slot that says more is malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Gives the host's stream this id.
    Open { stream: StreamId, offer: Offer },
    /// Answered when there are bytes. `count` is how many came. 0 without an error is the end.
    Recv { stream: StreamId, into: Span },
    /// `count` is how many the host took.
    Send { stream: StreamId, from: Span },
    /// The host forgets the id. It answers everything else that is out for this stream first.
    Close { stream: StreamId },
    /// Answered when the embedder wants something. The buffer gets a [`Command`](crate::Command)
    /// and its payload, and `count` is the length of both.
    NextCommand { into: Span },
    /// Answered at once.
    Report { job: JobId, news: News },
}

/// How much happened, and why it stopped. Both can be set.
#[derive(Clone, Copy, Debug)]
pub struct Reply {
    pub count: u64,
    pub error: Option<HostError>,
}

/// Slice 8 adds what only a network can say.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    Closed = 1,
    Denied,
    Unsupported,
    /// The host dropped the request without an answer.
    Unanswered,
    Failed,
}
impl HostError {
    fn from_wire(n: u32) -> Option<HostError> {
        use HostError::*;
        [Closed, Denied, Unsupported, Unanswered, Failed].into_iter().find(|e| *e as u32 == n)
    }
}

/// One request and its reply, in RAM.
#[repr(C, align(128))]
pub struct Slot {
    op: AtomicU32,
    stream: AtomicU32,
    args: [AtomicU64; 4],
    data: [[AtomicU64; 2]; 3],
    count: AtomicU64,
    error: AtomicU32,
    _pad: [AtomicU32; 7],
}

/// A request that makes no sense, or a slot number that is too high. Only a broken or captured
/// kernel writes one, so the machine stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadSlot;

/// What the first word of a slot can say. 0 is a slot that nobody has written.
mod op {
    pub const OPEN: u32 = 1;
    pub const RECV: u32 = 2;
    pub const SEND: u32 = 3;
    pub const CLOSE: u32 = 4;
    pub const NEXT_COMMAND: u32 = 5;
    pub const REPORT: u32 = 6;
}
/// A slot's words, private to whoever has them, so that nobody can change them any more.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct Words {
    op: u32,
    stream: u32,
    args: [u64; 4],
    data: [[u64; 2]; 3],
}
impl Words {
    fn span(span: Span) -> [[u64; 2]; 3] {
        [[span.at.0, span.len.into()], [0; 2], [0; 2]]
    }
    fn of(r: &Request) -> Words {
        let none = Words::default();
        match *r {
            Request::Open { stream, offer } => Words { op: op::OPEN, stream: stream.0, args: [offer.0.into(), 0, 0, 0], ..none },
            Request::Recv { stream, into } => Words { op: op::RECV, stream: stream.0, data: Words::span(into), ..none },
            Request::Send { stream, from } => Words { op: op::SEND, stream: stream.0, data: Words::span(from), ..none },
            Request::Close { stream } => Words { op: op::CLOSE, stream: stream.0, ..none },
            Request::NextCommand { into } => Words { op: op::NEXT_COMMAND, data: Words::span(into), ..none },
            Request::Report { job, news } => {
                let [a, b, c] = match news {
                    News::Loaded => [1, 0, 0],
                    News::NotStarted(why) => [2, why as u64, 0],
                    News::Ended(end) => [3, end.how as u64, end.code.into()],
                };
                Words { op: op::REPORT, args: [job.0.into(), a, b, c], ..none }
            }
        }
    }
    /// Only the one request that would be written like this.
    fn parse(&self) -> Option<Request> {
        let stream = StreamId(self.stream);
        let small = |n: u64| u32::try_from(n).ok();
        let span = || {
            let [at, len] = self.data[0];
            Some(Span { at: Gpa(at), len: small(len).filter(|len| *len != 0)? })
        };
        let request = match self.op {
            op::OPEN => Request::Open { stream, offer: Offer(small(self.args[0]).filter(|n| *n != 0)?) },
            op::RECV => Request::Recv { stream, into: span()? },
            op::SEND => Request::Send { stream, from: span()? },
            op::CLOSE => Request::Close { stream },
            op::NEXT_COMMAND => Request::NextCommand { into: span()? },
            op::REPORT => {
                let [job, kind, a, b] = self.args;
                let news = match kind {
                    1 => News::Loaded,
                    2 => News::NotStarted(StartError::from_wire(small(a)?)?),
                    3 => News::Ended(End { how: How::from_wire(small(a)?)?, code: small(b)? }),
                    _ => return None,
                };
                Request::Report { job: JobId(small(job)?), news }
            }
            _ => return None,
        };
        (Words::of(&request) == *self).then_some(request)
    }
}
impl Slot {
    /// Guest side.
    pub fn ask(&self, r: &Request) {
        let w = Words::of(r);
        self.op.store(w.op, Relaxed);
        self.stream.store(w.stream, Relaxed);
        for (to, v) in self.args.iter().zip(w.args) {
            to.store(v, Relaxed);
        }
        for (to, v) in self.data.iter().flatten().zip(w.data.into_iter().flatten()) {
            to.store(v, Relaxed);
        }
    }
    /// Host side. Copies the slot once and parses the copy.
    pub fn asked(&self) -> Result<Request, BadSlot> {
        let words = Words {
            op: self.op.load(Relaxed),
            stream: self.stream.load(Relaxed),
            args: self.args.each_ref().map(|a| a.load(Relaxed)),
            data: self.data.each_ref().map(|d| d.each_ref().map(|a| a.load(Relaxed))),
        };
        words.parse().ok_or(BadSlot)
    }
    /// Host side.
    pub fn answer(&self, r: Reply) {
        self.count.store(r.count, Relaxed);
        self.error.store(r.error.map_or(0, |e| e as u32), Relaxed);
    }
    /// Guest side.
    pub fn answered(&self) -> Result<Reply, BadSlot> {
        let error = match self.error.load(Relaxed) {
            0 => None,
            n => Some(HostError::from_wire(n).ok_or(BadSlot)?),
        };
        Ok(Reply { count: self.count.load(Relaxed), error })
    }
}

/// Everything that requests use, at [`BootRecord::slots`](crate::BootRecord::slots).
#[repr(C)]
pub struct SlotTable {
    pub slots: [Slot; SLOTS],
    pub cpus: [CpuRings; MAX_CPUS],
}
/// A reply goes to the CPU that sent the request.
#[repr(C)]
pub struct CpuRings {
    pub outbox: Ring,
    pub replies: Ring,
}

// SAFETY: every field is an atomic, down to the last one, and the assertions below leave no room for
// padding.
unsafe impl Atomics for SlotTable {}
const _: () = {
    assert!(size_of::<Slot>() == 128);
    assert!(offset_of!(Slot, op) == 0 && offset_of!(Slot, stream) == 4);
    assert!(offset_of!(Slot, args) == 8 && offset_of!(Slot, data) == 40);
    assert!(offset_of!(Slot, count) == 88 && offset_of!(Slot, error) == 96);
    assert!(offset_of!(Ring, tail) == 0 && offset_of!(Ring, head) == 128);
    assert!(offset_of!(Ring, slots) == 256 && size_of::<Ring>() == 256 + SLOTS * 4);
    assert!(offset_of!(CpuRings, outbox) == 0);
    assert!(offset_of!(CpuRings, replies) == size_of::<Ring>());
    assert!(size_of::<CpuRings>() == 2 * size_of::<Ring>());
    assert!(offset_of!(SlotTable, slots) == 0 && offset_of!(SlotTable, cpus) == SLOTS * 128);
    assert!(size_of::<SlotTable>() == SLOTS * 128 + MAX_CPUS * size_of::<CpuRings>());
};
