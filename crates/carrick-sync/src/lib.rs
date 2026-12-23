//! Lock order, and the one way to wait.
//!
//! Everything is generic over a [`Platform`], so the model checker, hosted tests and the kernel
//! run the same source. The README says what must hold, and how that is checked.
#![cfg_attr(not(test), no_std)]
#![deny(clippy::todo)]

#[macro_use]
mod story;
#[cfg(test)]
mod model;

mod drain;
mod gate;
mod level;
mod list;
mod lock;
#[cfg(carrick_planted)]
pub mod mistakes;
mod node;
mod on_cpu;
mod platform;
mod word;

pub use drain::*;
pub use gate::*;
pub use level::*;
pub use lock::*;
pub use node::*;
pub use on_cpu::*;
pub use platform::*;
pub use word::*;

pub use carrick_wire::Ticks;
use carrick_wire::{check, must, order, stop, wrong};
