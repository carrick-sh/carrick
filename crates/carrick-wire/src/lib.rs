//! What the host and the guest kernel agree on. The only code that both sides compile.
//!
//! It has no word for a thread, a wait, a signal or an address space (OWNER).
#![no_std]

pub mod arm64;
mod boot;
mod bytes;
mod command;
#[deny(missing_docs, reason = "an embedder sees these through `carrick`")]
mod end;
pub mod image;
mod mistake;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(test)]
mod model;
mod num;
mod racy;
pub mod reason;
mod record;
mod ring;
mod slot;
mod stop;
mod stumble;
mod threads;
mod ticks;
mod wall;
pub mod x86;

pub use boot::*;
pub use bytes::*;
pub use command::*;
pub use end::*;
pub use mistake::*;
pub use num::*;
pub use racy::*;
pub use record::*;
pub use ring::*;
pub use slot::*;
pub use stop::*;
pub use stumble::*;
pub use threads::*;
pub use ticks::*;
pub use wall::*;
