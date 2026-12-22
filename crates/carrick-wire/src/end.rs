//! How a process ended, or why it never ran, in words that every personality understands.

/// It travels with the event, so "ended, status unknown" can't be written (LEAVE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    pub how: How,
    /// In the dying process's own terms. 0 if somebody else ended it.
    pub code: u32,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    Exited = 1,
    Faulted,
    Killed,
    OutOfMemory,
}

/// Why a program never ran.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    NoMemory = 1,
    /// This kernel has no such personality.
    NoPersonality,
    /// The payload makes no sense, or isn't a program for this CPU.
    BadProgram,
    /// It was killed before it had loaded.
    Killed,
}
