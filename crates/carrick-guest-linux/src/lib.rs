//! Linux, as a personality of the kernel.
//!
//! [`arguments!`] says what a call's arguments are, and [`LinuxRegs`] says where each CPU keeps them.
//! `door` sends each call to the file of its family: `process`, `exec`, `files`, `pipe`, `memory`, `signal`, `users`,
//! `machine` or `start`.
//! [`place`] gets a program into its space, and [`Linux`] is what the kernel knows of all this.
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]

mod beside {
    /// The tests beside a file that the loom model in `carrick-kernel` compiles too, by its path. There this means nothing.
    macro_rules! tests_beside {
        () => {
            #[cfg(test)]
            pub(crate) mod tests;
        };
    }
    /// How many of something are done in one hold of a lock. In the model it's one at a time, so that a few processes are enough to
    /// have a second hold, and others come in between.
    macro_rules! fewer_in_the_model {
        ($how_many:expr) => {
            $how_many
        };
    }
    pub(crate) use {fewer_in_the_model, tests_beside};
}
#[cfg(carrick_planted)]
use carrick_files::Attr;
use {
    beside::{fewer_in_the_model, tests_beside},
    carrick_wire::wrong,
};

mod about;
mod args;
mod at_file;
mod attributes;
mod bell;
#[cfg(test)]
mod calls;
mod chain;
mod change;
mod clock;
mod counter;
mod descriptors;
mod devices;
mod door;
mod epoll;
mod eventfd;
mod exec;
mod family;
mod farewell;
#[expect(dead_code, reason = "its calls come next (#5819, 6.7)")]
mod fifo;
#[expect(dead_code, reason = "its calls come with 6.7 (#5819)")]
mod file_locks;
mod file_systems;
mod files;
mod folders;
mod futex;
mod launch;
mod links;
mod linux;
mod listed;
mod load;
mod long_list;
mod machine;
mod memory;
#[cfg(carrick_planted)]
pub mod mistakes;
mod mounting;
mod names;
mod news;
mod node;
mod open;
mod paths;
mod pidfd;
mod pipe;
mod polls;
mod prctl;
mod proc;
mod process;
mod read;
mod regs;
mod rseq;
mod signal;
mod signalfd;
mod sleep;
mod sockets;
mod start;
mod streams;
#[expect(dead_code, reason = "each thread gets one next (#5819)")]
mod table;
mod timers;
mod turns;
mod usage;
mod users;
mod write;
mod write_file;

pub use about::first_limit;
pub use args::{
    Always, Arg, Argument, Arguments, Dup3Fds, Fits, GetrandomBuffer, LengthOf, MaskBytes,
    NotCopied, PieceList, Place, PlaceInTheChild, PlaceOrNull, PlaceToPut, PollList,
    ReadOrWriteBuffer, RoomFor, RoomForALink, RoomForAPath, RoomForNames, RoomForPages, Text,
    TextList, Undecided, Unread, pieces_of,
};
/// For [`arguments!`], which names an error by its type.
#[doc(hidden)]
pub use carrick_linux_abi::or;
pub use linux::Linux;
pub use load::{Brought, Loader, Opened, STACK, Start, Strings, place};
pub use memory::{Most, begin_heap, move_heap};
use regs::CpuOf;
pub use regs::{
    Base, Begins, FrameInputs, Heard, LinuxRegs, Mistake, RestoreVectors, SigreturnFailed,
    SigreturnRead, SigreturnReady, SigreturnStage, SigreturnStep, StoppedInACall,
};
