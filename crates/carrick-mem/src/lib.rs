//! Counted pointers, frames, address spaces, and the only way to touch user memory.
#![no_std]
// What comes later is a `todo!()` with a name, under an exemption that names it too.
#![deny(clippy::todo)]

mod collections;
mod frames;
mod free_list;
mod heap;
mod image;
mod live;
#[cfg(carrick_planted)]
pub mod mistakes;
mod ref_;
mod space;
mod stacks;
mod tables;
mod transfer;

pub use collections::*;
pub use frames::*;
pub use image::*;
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
    /// Asked whenever somebody wants frames. If not, it's as if none were free. Only a test ever says no.
    fn may_allocate() -> bool {
        true
    }
    /// Called for each entry of a [`Map`] that somebody looks at. Only a test's machine counts them, to see how long a lock
    /// is held.
    fn step() {}
}
