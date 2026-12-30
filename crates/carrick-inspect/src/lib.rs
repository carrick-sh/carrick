//! What every tool needs that looks into a kernel's memory from outside, whether that is a machine that runs or a file that somebody has kept of
//! one: address spaces, stacks and names (#5429).
//!
//! It knows no hypervisor, and not what anybody wants to find out. Whatever it reads is a stranger's word: each address is checked, each walk has
//! an end, and what can't be read is said and never guessed.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod image;
mod memory;
#[cfg(carrick_planted)]
pub mod mistakes;
mod names;
mod space;
mod stack;
mod threads;
mod unwind;

pub use image::*;
pub use memory::*;
pub use names::*;
pub use space::*;
pub use stack::*;
pub use threads::*;
pub use unwind::*;

pub use carrick_machine::{Gpa, KernelVa};
