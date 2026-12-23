//! What the host and the guest kernel agree on. The only code that both sides compile.
//!
//! It has no word for a thread, a wait, a signal or an address space (OWNER).
#![no_std]
#![expect(unused_variables, reason = "the bodies are still `todo!()`")]

pub mod arm64;
mod boot;
mod bytes;
mod command;
mod end;
mod mistake;
#[cfg(carrick_planted)]
pub mod mistakes;
mod num;
mod racy;
mod record;
mod slot;
mod stop;
mod ticks;
pub mod x86;

pub use boot::*;
pub use bytes::*;
pub use command::*;
pub use end::*;
pub use mistake::*;
pub use num::*;
pub use racy::*;
pub use record::*;
pub use slot::*;
pub use stop::*;
pub use ticks::*;
