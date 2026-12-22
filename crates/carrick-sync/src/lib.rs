//! Lock order, and the one way to wait.
//!
//! Everything is generic over a [`Platform`], so the model checker, hosted tests and the kernel
//! run the same source. The README says what must hold, and how that is checked.
#![no_std]
#![deny(clippy::todo)]

#[cfg(test)]
extern crate std;

#[macro_use]
mod mistake;
#[cfg(test)]
mod model;

mod drain;
mod gate;
mod level;
mod list;
mod lock;
mod node;
mod platform;
mod word;

pub use drain::*;
pub use gate::*;
pub use level::*;
pub use lock::*;
pub use node::*;
pub use platform::*;
pub use word::*;

/// The kernel contradicts itself, so it stops.
#[inline]
#[track_caller]
fn check(ok: bool, what: &'static str) {
    if !ok {
        panic!("{what}")
    }
}
