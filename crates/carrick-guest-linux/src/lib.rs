//! Linux, as a personality of the kernel.
//!
//! So far it has what needs no kernel: where a program's numbers become something ([`Arg`]), where each CPU
//! keeps them ([`LinuxRegs`]), and how a program gets into its space ([`place`]). 1.5b adds the personality.
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]

mod door;
mod load;
#[cfg(carrick_planted)]
pub mod mistakes;
mod regs;

pub use door::Arg;
pub use load::{Start, place};
pub use regs::LinuxRegs;
