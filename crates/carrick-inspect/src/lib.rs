//! What every tool needs that looks into a kernel's memory from outside, whether that is a machine that runs or a file that somebody has kept of
//! one: address spaces, stacks and names (#5429).
//!
//! It knows no hypervisor, and not what anybody wants to find out. Whatever it reads is a stranger's word: each address is checked, each walk has
//! an end, and what can't be read is said and never guessed.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod memory;
#[cfg(carrick_planted)]
#[expect(missing_docs, reason = "each says what goes wrong")]
pub mod mistakes;
mod space;
mod stack;

pub use memory::*;
pub use space::*;
pub use stack::*;

pub use carrick_machine::{Gpa, KernelVa};
