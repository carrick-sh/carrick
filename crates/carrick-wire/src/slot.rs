//! Requests to the host. Each waits in a numbered slot, and is answered exactly once (SLOT).
use crate::{Gpa, MAX_CPUS};
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64};

/// How many requests a machine can have out at once.
pub const SLOTS: usize = 1 << 14;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotId(pub u16);

/// The guest picks it, so it always knows the name of what it must close.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamOp {
    Open,
    Recv,
    Send,
    Accept,
    Option,
    Close,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlOp {
    /// Answered when the embedder wants something.
    NextCommand,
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
}
const _: () = assert!(size_of::<Slot>() == 128);

/// Only a broken or captured kernel writes one, so the machine stops.
#[derive(Debug)]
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
    tail: AtomicU32,
    _pad: [u32; 31],
    head: AtomicU32,
    _pad2: [u32; 31],
    slots: [AtomicU16; SLOTS],
}
impl Ring {
    /// One sender at a time. True if the other side may have stopped looking, and must be told.
    #[must_use]
    pub fn push(&self, slot: SlotId) -> bool {
        todo!()
    }
    /// One receiver. After `None`, the next `push` is sure to return true.
    pub fn pop(&self) -> Option<SlotId> {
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
