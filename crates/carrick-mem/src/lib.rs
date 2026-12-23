//! Counted pointers, frames, address spaces, and the only way to touch user memory.
#![no_std]

#[deny(clippy::todo)]
mod collections;
#[deny(clippy::todo)]
mod frames;
#[deny(clippy::todo)]
mod free_list;
#[deny(clippy::todo)]
mod heap;
#[cfg(carrick_planted)]
pub mod mistakes;
#[deny(clippy::todo)]
mod ref_;
#[expect(dead_code, unused_variables, reason = "the bodies are still `todo!()`")]
mod space;
#[deny(clippy::todo)]
mod stacks;
#[expect(dead_code, unused_variables, reason = "the bodies are still `todo!()`")]
mod tables;
#[expect(dead_code, unused_variables, reason = "the bodies are still `todo!()`")]
mod transfer;

pub use collections::*;
pub use frames::*;
pub use ref_::*;
pub use space::*;
pub use stacks::*;
pub use tables::*;
pub use transfer::*;

use carrick_arch::Arch;
use carrick_sync::Platform;
use carrick_wire::Count;

/// The one parameter of everything above `carrick-sync`: the machine underneath.
pub trait Sys: Platform {
    type A: Arch;
    /// Where everything that allocates gets its memory, so that a test can count it all, and refuse
    /// any of it. There from before the first allocation until the machine stops.
    fn memory() -> &'static Memory<Self>;
    /// One more of these on this CPU. For tests that want exact numbers, so it's one addition.
    fn count(what: Count);
}
