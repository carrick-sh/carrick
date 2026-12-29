//! Looks at a machine's kernel from the host: where its threads sleep just now (#5429).
//!
//! What comes out is [`Looks`], and that is data: addresses, and no names. Tables, scripts and comparisons are made of it, each in a step of its
//! own, and none of them needs the machine any more.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod looker;
mod looks;
#[cfg(carrick_planted)]
pub mod mistakes;
mod running;

pub use looker::*;
pub use looks::*;
pub use running::*;

pub use carrick_inspect::{Call, Cut, KernelId, KernelThread, KernelVa, Stack, StackEnd};
