//! Counted pointers, frames, address spaces, and the only way to touch user memory.
#![no_std]
#![expect(dead_code, unused_variables, reason = "the bodies are still `todo!()`")]

mod collections;
mod frames;
mod ref_;
mod space;
mod tables;
mod transfer;

pub use collections::*;
pub use frames::*;
pub use ref_::*;
pub use space::*;
pub use tables::*;
pub use transfer::*;

use carrick_arch::Arch;
use carrick_sync::Platform;

/// The one parameter of everything above `carrick-sync`: the machine underneath.
pub trait Sys: Platform {
    type A: Arch;
}
