//! Linux, as a personality of the kernel.
//!
//! [`arguments!`] says what a call's arguments are, and [`LinuxRegs`] says where each CPU keeps them.
//! `door` sends each call to the file of its family: `process`, `exec`, `files`, `pipe`, `memory`, `signal` or `start`.
//! [`place`] gets a program into its space, and [`Linux`] is what the kernel knows of all this.
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]

mod args;
#[cfg(test)]
mod calls;
mod descriptors;
mod door;
mod exec;
mod family;
mod files;
mod linux;
mod load;
mod memory;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the calls that use it come next: #4674")
)]
mod pipe;
mod process;
mod regs;
mod signal;
mod start;
mod write;

pub use args::{
    Always, Arg, Argument, Arguments, Dup3Fds, GetrandomBuffer, LengthOf, NotCopied, Place,
    PlaceInTheChild, PlaceOrNull, PlaceToPut, PollList, ReadOrWriteBuffer, Text, TextList,
    Undecided, Unread, WritevPieces, pieces_of_writev,
};
/// For [`arguments!`], which names an error by its type.
#[doc(hidden)]
pub use carrick_linux_abi::or;
pub use linux::Linux;
pub use load::{Brought, Loader, ROOM as STACK_ROOM, Start, Strings, parse, place};
use regs::CpuOf;
pub use regs::{Base, LinuxRegs};
pub use start::first_limit;
