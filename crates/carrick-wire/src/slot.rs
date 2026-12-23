//! Requests to the host. Each waits in a numbered slot, and is answered exactly once (SLOT).
//!
//! Nothing in a slot says when it is ready. Its number goes through a [`Ring`] after it has been written,
//! and whoever takes the number out sees all of it.
use crate::{Atomics, Gpa, JobId, MAX_CPUS, News, Offer, Ring, laid_out, low_half, numbered};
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

/// The most bytes that one request may name, so whatever the host does for it is soon done. A longer one is
/// malformed.
pub const MOST_BYTES: u32 = 1 << 20;

/// Guest memory that the host may touch until it answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub at: Gpa,
    pub len: u32,
}

/// What the guest wants. Each says only what it needs, so a slot that says more is malformed. Slice 8 adds
/// addresses, connections and options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Gives the host's stream this id.
    Open { stream: StreamId, offer: Offer },
    /// The host forgets the id. It answers everything else that it has taken for this stream first, each with
    /// what had moved. If something is still in another CPU's outbox, the host may see it too late, and then
    /// that stream isn't open.
    Close { stream: StreamId },
    /// Answered when there are bytes, and `count` is how many came. A `count` of 0 without an error is
    /// the end of the stream.
    Recv { stream: StreamId, into: Span },
    /// `count` is how many bytes the host took.
    Send { stream: StreamId, from: Span },
    /// Answered when the embedder wants something. The buffer gets a [`Command`](crate::Command) and its
    /// payload, and `count` is the length of both.
    NextCommand { into: Span },
    /// What became of a job. Answered at once.
    Report { job: JobId, news: News },
}

// Never 0, so that a slot that nobody has written is malformed.
const OPEN: u32 = 1;
const CLOSE: u32 = 2;
const RECV: u32 = 3;
const SEND: u32 = 4;
const NEXT_COMMAND: u32 = 5;
const REPORT: u32 = 6;

/// A request as it lies in its slot. What it doesn't use is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Words {
    op: u32,
    stream: u32,
    args: [u64; 4],
    /// Where some bytes are, and how many.
    data: [[u64; 2]; 3],
}
impl Words {
    fn new(op: u32, stream: StreamId, args: [u64; 4], data: Option<Span>) -> Words {
        let data = data.map_or([0; 2], |span| [span.at.0, span.len.into()]);
        Words {
            op,
            stream: stream.0,
            args,
            data: [data, [0; 2], [0; 2]],
        }
    }
}
impl Request {
    fn words(&self) -> Words {
        let nobody = StreamId(0);
        match *self {
            Request::Open { stream, offer } => {
                Words::new(OPEN, stream, [offer.0.into(), 0, 0, 0], None)
            }
            Request::Close { stream } => Words::new(CLOSE, stream, [0; 4], None),
            Request::Recv { stream, into } => Words::new(RECV, stream, [0; 4], Some(into)),
            Request::Send { stream, from } => Words::new(SEND, stream, [0; 4], Some(from)),
            Request::NextCommand { into } => Words::new(NEXT_COMMAND, nobody, [0; 4], Some(into)),
            Request::Report { job, news } => {
                let [kind, why, code] = news.words();
                Words::new(REPORT, nobody, [job.0.into(), kind, why, code], None)
            }
        }
    }
    /// The request that these words look like. It has looked at no others, and at no more of each than it
    /// needs.
    fn like(words: &Words) -> Option<Request> {
        let stream = StreamId(words.stream);
        let [first, news @ ..] = words.args;
        let [[at, len], ..] = words.data;
        // Nobody asks to open nothing, or to move no bytes.
        let most = if crate::wrong!(AnyLengthPasses) {
            u32::MAX
        } else {
            MOST_BYTES
        };
        let offer = Some(Offer(low_half(first))).filter(|offer| *offer != Offer::NONE);
        let span = Some(Span {
            at: Gpa(at),
            len: low_half(len),
        })
        .filter(|span| (1..=most).contains(&span.len));
        Some(match words.op {
            OPEN => Request::Open {
                stream,
                offer: offer?,
            },
            CLOSE => Request::Close { stream },
            RECV => Request::Recv {
                stream,
                into: span?,
            },
            SEND => Request::Send {
                stream,
                from: span?,
            },
            NEXT_COMMAND => Request::NextCommand { into: span? },
            REPORT => Request::Report {
                job: JobId(low_half(first)),
                news: News::like(news)?,
            },
            _ => return None,
        })
    }
}

/// How much happened, and why it stopped. Both can be set.
///
/// Whoever asked knows how much there was to do, and holds the host to it: a `count` that is higher makes
/// no sense either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub count: u64,
    pub error: Option<HostError>,
}

numbered! {
    /// Slice 8 adds what only a network can say.
    pub enum HostError {
        Closed = 1,
        Denied = 2,
        Unsupported = 3,
        /// The host dropped the request without an answer.
        Unanswered = 4,
        Failed = 5,
    }
}

/// One request and its reply, in RAM. Everything up to `data` is the request. The reply that lies behind it
/// is still the last one while the next request is out, and nobody reads the padding.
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

/// A slot, or the number of one, that makes no sense. No correct kernel writes such a request, and no
/// correct host such a reply. So the machine stops, or the kernel does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadSlot;

impl Slot {
    /// Spike: how far the stream was written, and with which byte this request begins.
    pub fn spike_written(&self, n: u64) {
        self._pad[0].store(
            low_half(n & 0xffff_ffff),
            core::sync::atomic::Ordering::Release,
        )
    }
    pub fn spike_asked(&self, n: u64) {
        self._pad[1].store(low_half(n & 0xffff_ffff), Relaxed)
    }
    /// Where the stream's ring begins, and how long it is.
    pub fn spike_ring(&self, start: u64, len: u32) {
        self._pad[2].store(low_half(start >> 12), Relaxed);
        self._pad[3].store(len, Relaxed);
    }
    /// Somebody waits for the answer: until this request is over, or for as long as the stream lives.
    pub fn spike_waits(&self, now: bool) {
        self._pad[4].store(now.into(), Relaxed)
    }
    pub fn spike_ends(&self, yes: bool) {
        self._pad[5].store(yes.into(), Relaxed)
    }
    /// Nobody waits for it, and after `count` bytes there are no more.
    pub fn spike_quiet(&self, count: u64) -> bool {
        let all =
            self._pad[0].load(Relaxed) == self._pad[1].load(Relaxed).wrapping_add(low_half(count));
        all && self._pad[4].load(Relaxed) == 0 && self._pad[5].load(Relaxed) == 0
    }
    /// What lies behind the first `taken` bytes of this request, in one piece.
    pub fn spike_next(&self, taken: u32) -> Option<Span> {
        let end = self._pad[1].load(Relaxed).wrapping_add(taken);
        let waiting = self._pad[0]
            .load(core::sync::atomic::Ordering::Acquire)
            .wrapping_sub(end);
        let size = self._pad[3].load(Relaxed);
        if waiting == 0 || waiting > size {
            return None;
        }
        let at = end % size;
        Some(Span {
            at: Gpa((u64::from(self._pad[2].load(Relaxed)) << 12) + u64::from(at)),
            len: waiting.min(size - at),
        })
    }
    /// Guest side. Writes every word, so nothing is left of an earlier request.
    pub fn ask(&self, request: &Request) {
        let words = request.words();
        self.op.store(words.op, Relaxed);
        self.stream.store(words.stream, Relaxed);
        for (place, word) in self.args.iter().zip(words.args) {
            place.store(word, Relaxed);
        }
        for (place, word) in self.data.iter().flatten().zip(words.data.iter().flatten()) {
            place.store(*word, Relaxed);
        }
    }
    /// Host side. Copies the slot once, and looks only at the copy.
    ///
    /// A slot is parsed by writing it again. If the request that it looks like isn't written as exactly
    /// these words, it says something that we wouldn't have read.
    ///
    /// Whether the bytes are in RAM, or the stream is open, is for whoever knows that.
    pub fn asked(&self) -> Result<Request, BadSlot> {
        let words = Words {
            op: self.op.load(Relaxed),
            stream: self.stream.load(Relaxed),
            args: self.args.each_ref().map(|word| word.load(Relaxed)),
            data: (self.data.each_ref()).map(|span| span.each_ref().map(|word| word.load(Relaxed))),
        };
        let request = Request::like(&words).ok_or(BadSlot)?;
        if request.words() == words || crate::wrong!(SpareWordPasses) {
            Ok(request)
        } else {
            Err(BadSlot)
        }
    }
    /// Host side.
    pub fn answer(&self, reply: Reply) {
        self.count.store(reply.count, Relaxed);
        self.error
            .store(reply.error.map_or(0, |why| why as u32), Relaxed);
    }
    /// Guest side.
    pub fn answered(&self) -> Result<Reply, BadSlot> {
        let count = self.count.load(Relaxed);
        let error = match self.error.load(Relaxed) {
            0 => None,
            why if crate::wrong!(UnknownErrorPasses) => HostError::numbered(why),
            why => Some(HostError::numbered(why).ok_or(BadSlot)?),
        };
        Ok(Reply { count, error })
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
// SAFETY: as above.
unsafe impl Atomics for Slot {}
const _: () = {
    laid_out(size_of::<Slot>() == 128);
    laid_out(offset_of!(Slot, op) == 0 && offset_of!(Slot, stream) == 4);
    laid_out(offset_of!(Slot, args) == 8 && offset_of!(Slot, data) == 40);
    laid_out(offset_of!(Slot, count) == 88 && offset_of!(Slot, error) == 96);
    laid_out(offset_of!(CpuRings, outbox) == 0);
    laid_out(offset_of!(CpuRings, replies) == size_of::<Ring>());
    laid_out(size_of::<CpuRings>() == size_of::<[Ring; 2]>());
    laid_out(offset_of!(SlotTable, slots) == 0 && offset_of!(SlotTable, cpus) == SLOTS * 128);
    let rings = size_of::<SlotTable>().wrapping_sub(SLOTS * 128);
    laid_out(rings == size_of::<[CpuRings; MAX_CPUS]>());
};
