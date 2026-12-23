//! How a process ended, or why it never ran, in words that every personality understands.
use crate::numbered;

/// It travels with the event, so "ended, status unknown" can't be written (LEAVE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    pub how: How,
    /// In the dying process's own terms. 0 if somebody else ended it.
    pub code: u32,
}

numbered! {
    pub enum How {
        Exited = 1,
        Faulted = 2,
        Killed = 3,
        OutOfMemory = 4,
    }
}

numbered! {
    /// Why a program never ran.
    pub enum StartError {
        NoMemory = 1,
        /// This kernel has no such personality.
        NoPersonality = 2,
        /// The payload makes no sense, or isn't a program for this CPU.
        BadProgram = 3,
        /// It was killed before it had loaded.
        Killed = 4,
        /// Two parts of the program share a page. Linux may run it, and we don't yet.
        SharedPage = 5,
    }
}
