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
        /// It needed memory, and there was none. A program gets a page when it first touches it, so this can come at
        /// any time, and also if it has begun with too little.
        OutOfMemory = 4,
    }
}

numbered! {
    /// Why a program never ran.
    pub enum StartError {
        /// There was no room for what the program brings along. Whatever else it has is only addresses at first. So a
        /// program that needs more than there is may start, and end as [`How::OutOfMemory`].
        NoMemory = 1,
        /// This kernel has no such personality.
        NoPersonality = 2,
        /// The payload makes no sense, or isn't a program for this CPU.
        BadProgram = 3,
        /// It was killed before it had loaded.
        Killed = 4,
        /// Two parts of the program share a page. Linux may run it, and we don't yet.
        SharedPage = 5,
        /// There is no such program, or no such working folder, in the image.
        NotFound = 6,
        /// A mount that the container asked for can't be made: there is no folder at its path.
        BadMount = 7,
    }
}
