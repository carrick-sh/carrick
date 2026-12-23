//! Linux, as a personality of the kernel.
//!
//! [`Arg`] is where a program's numbers become something, and [`LinuxRegs`] says where each CPU keeps them.
//! [`place`] gets a program into its space, and [`Linux`] is what the kernel knows of all this.
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]

mod door;
mod linux;
mod load;
#[cfg(carrick_planted)]
pub mod mistakes;
mod regs;
mod write;

pub use door::Arg;
pub use linux::Linux;
pub use load::{Start, place};
pub use regs::LinuxRegs;
