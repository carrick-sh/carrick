//! Requests to the host. Each waits in a numbered slot, and is answered exactly once (SLOT).
use crate::{Atomics, Gpa, MAX_CPUS, laid_out};
use core::{
    mem::offset_of,
    sync::atomic::{AtomicU32, AtomicU64},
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

/// What to do with a stream. `args` that aren't named here are 0, and `data` is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamOp {
    /// Gives the host's stream this id. `args[0]` is the [`Offer`](crate::Offer) to open. Slice 8
    /// adds addresses.
    Open,
    /// Answered when there are bytes. `data` is where they go, and `count` is how many came. A
    /// `count` of 0 without an error is the end of the stream.
    Recv,
    /// `data` is the bytes, and `count` is how many the host took. If `args[0]` is 1, they are the
    /// last ones.
    Send,
    /// Answered when somebody connects. `args[0]` is the [`StreamId`] that the connection gets.
    Accept,
    /// `args[0]` is the option, and `args[1]` its value. Slice 8 lists them.
    Option,
    /// The host forgets the id. It answers everything else that is out for this stream first, each
    /// with what had moved.
    Close,
}
/// What the control thread asks. `args` that aren't named here are 0, and `data` is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlOp {
    /// Answered when the embedder wants something. `data` is one buffer, which gets a
    /// [`Command`](crate::Command) and its payload. `count` is the length of both.
    NextCommand,
    /// `args` are the [`JobId`](crate::JobId), the [`News`](crate::News), and what that says about
    /// the other two. Answered at once.
    Report,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Stream(StreamId, StreamOp),
    Control(ControlOp),
}

/// Guest memory that the host may touch until it answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub at: Gpa,
    pub len: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub op: Op,
    pub args: [u64; 4],
    /// Unused places have length 0.
    pub data: [Span; 3],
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

impl Slot {
    /// Guest side.
    pub fn ask(&self, r: &Request) {
        todo!()
    }
    /// Host side. Copies the slot once and parses the copy.
    pub fn asked(&self) -> Result<Request, BadSlot> {
        todo!()
    }
    /// Host side.
    pub fn answer(&self, r: Reply) {
        todo!()
    }
    /// Guest side.
    pub fn answered(&self) -> Reply {
        todo!()
    }
}

/// Slot numbers on their way from one side to the other. It has a place for every slot and a slot
/// is in one ring at most, so it can't overflow.
#[repr(C, align(128))]
pub struct Ring {
    /// Written by the sender.
    tail: AtomicU32,
    _pad: [AtomicU32; 31],
    /// Written by the receiver.
    head: AtomicU32,
    _pad2: [AtomicU32; 31],
    slots: [AtomicU32; SLOTS],
}
impl Ring {
    /// One sender at a time. True if the other side may have stopped looking, and must be told.
    #[must_use]
    pub fn push(&self, slot: SlotId) -> bool {
        todo!()
    }
    /// One receiver. After `None`, the next `push` is sure to return true. What it returns is always
    /// below [`SLOTS`].
    pub fn pop(&self) -> Result<Option<SlotId>, BadSlot> {
        todo!()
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
    laid_out(size_of::<Slot>() == 128);
    laid_out(offset_of!(Slot, op) == 0 && offset_of!(Slot, stream) == 4);
    laid_out(offset_of!(Slot, args) == 8 && offset_of!(Slot, data) == 40);
    laid_out(offset_of!(Slot, count) == 88 && offset_of!(Slot, error) == 96);
    laid_out(offset_of!(Ring, tail) == 0 && offset_of!(Ring, head) == 128);
    laid_out(offset_of!(Ring, slots) == 256 && size_of::<Ring>() == 256 + SLOTS * 4);
    laid_out(offset_of!(CpuRings, outbox) == 0);
    laid_out(offset_of!(CpuRings, replies) == size_of::<Ring>());
    laid_out(size_of::<CpuRings>() == 2 * size_of::<Ring>());
    laid_out(offset_of!(SlotTable, slots) == 0 && offset_of!(SlotTable, cpus) == SLOTS * 128);
    laid_out(size_of::<SlotTable>() == SLOTS * 128 + MAX_CPUS * size_of::<CpuRings>());
};
