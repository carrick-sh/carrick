//! What the host and the guest kernel agree on. The only code that both sides compile.
//!
//! It has no word for a thread, a wait, a signal or an address space (OWNER).
#![no_std]

pub mod arm64;
#[macro_use]
mod bytes;
mod boot;
mod command;
mod end;
mod mistake;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(carrick_planted)]
pub use mistakes::MISTAKES;
mod num;
mod racy;
mod record;
mod ring;
mod slot;
mod stop;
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
