//! What the embedder asks of the kernel, and what the kernel tells it. Only the layout is here: the
//! kernel's control thread and the host library each write one side of it.
//!
//! The control thread keeps one [`NextCommand`](crate::ControlOp::NextCommand) out, with a buffer.
//! The host answers it with a [`Command`] at the start of that buffer, and its payload right after.
//! What became of a job goes the other way, in the `args` of a [`Report`](crate::ControlOp::Report).
use crate::{PersonalityName, record};
use core::mem::offset_of;

/// A program that the host started. The host picks the number, and never uses one twice. It is all
/// that the host knows about the program (OWNER).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct JobId(pub u32);
// SAFETY: single `u32` field, no padding, any bytes are valid.
unsafe impl crate::Record for JobId {}

/// A stream that the host holds ready for a program it starts. The kernel gives it a
/// [`StreamId`](crate::StreamId) when it opens it. 0 is none.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer(pub u32);
// SAFETY: single `u32` field, no padding, any bytes are valid.
unsafe impl crate::Record for Offer {}
impl Offer {
    pub const NONE: Offer = Offer(0);
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    /// Start a program. [`News::Loaded`] or [`News::NotStarted`] says how it went.
    Launch = 1,
    /// End the job's program, whatever it is doing. One that has ended already is no mistake.
    Kill,
    /// End every program. When all have been reported, halt with
    /// [`HaltCode::DONE`](crate::HaltCode::DONE).
    Stop,
}

record! {
/// The start of the buffer. Everything after `job` is for a launch, and zero otherwise. `Stop` has
/// no job either.
///
/// The host mustn't send what doesn't fit into the buffer: it tells the embedder instead.
pub struct Command {
    /// A [`Verb`].
    pub verb: u32,
    pub job: JobId,
    pub personality: PersonalityName,
    /// Standard input, output and error. The same number twice is one stream, so that what goes to
    /// both keeps its order.
    pub stdio: [Offer; 3],
    /// How many bytes follow. Only the personality reads them.
    pub payload: u32,
}
}
const _: () = {
    assert!(size_of::<Command>() == 40);
    assert!(offset_of!(Command, verb) == 0 && offset_of!(Command, job) == 4);
    assert!(offset_of!(Command, personality) == 8);
    assert!(offset_of!(Command, stdio) == 24 && offset_of!(Command, payload) == 36);
};

/// What became of a job. `args[0]` of the `Report` is the [`JobId`], and `args[1]` is one of these.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum News {
    /// It has loaded, and runs from now on.
    Loaded = 1,
    /// It never ran, and nothing more will be said of it. `args[2]` is a
    /// [`StartError`](crate::StartError).
    NotStarted,
    /// It has ended, and the host has taken all its output. `args[2]` is a [`How`](crate::How), and
    /// `args[3]` the code.
    Ended,
}
