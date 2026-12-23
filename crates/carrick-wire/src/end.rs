//! How a process ended, or why it never ran, in words that every personality understands.
use crate::numbered;

/// How a program ended.
///
/// It travels with the event, so "ended, status unknown" can't be written (LEAVE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    /// By itself, or who else ended it.
    pub how: How,
    /// In the dying process's own terms. 0 if somebody else ended it.
    pub code: u32,
}

numbered! {
    /// Who or what ended a program.
    pub enum How {
        /// It ended itself, and the code is the one it gave.
        Exited = 1,
        /// It made a mistake that the CPU noticed. For a Linux program, the code is the signal's number.
        Faulted = 2,
        /// Somebody outside ended it, or the machine was stopped.
        Killed = 3,
        /// The machine had no memory left for it.
        OutOfMemory = 4,
    }
}

numbered! {
    /// Why a program never ran.
    pub enum StartError {
        /// It is too big for what the machine has free, or leaves no room for a stack.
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
