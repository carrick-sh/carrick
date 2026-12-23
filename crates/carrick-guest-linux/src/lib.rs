//! Linux, as a personality of the kernel.
//!
//! [`Arg`] is where a program's numbers become something, and [`LinuxRegs`] says where each CPU keeps them.
//! `door` sends each call to the file of its family: `family`, `files`, `pipe`, `memory`, `signal` or `start`.
//! [`place`] gets a program into its space, and [`Linux`] is what the kernel knows of all this.
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the calls that use it come next: #4643")
)]
mod descriptors;
mod door;
mod family;
mod files;
mod linux;
mod load;
mod memory;
#[cfg(carrick_planted)]
pub mod mistakes;
mod pipe;
mod regs;
mod signal;
mod start;
mod write;

pub use door::{Arg, pieces_of_writev};
pub use linux::Linux;
pub use load::{Start, place};
pub use regs::LinuxRegs;
