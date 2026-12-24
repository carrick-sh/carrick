//! The kernel's core: threads, processes, requests to the host, and streams.
//!
//! It serves every personality through the traits in `role`, and never asks which one it has.
#![no_std]
#![expect(dead_code, unused_variables, reason = "the bodies are still `todo!()`")]

mod audit;
mod boot;
mod container;
mod control;
mod drain;
mod fork;
mod host;
mod idle;
mod job;
#[cfg(carrick_planted)]
pub mod mistakes;
mod panic;
mod process;
mod random;
mod role;
mod sched;
mod stream;
mod thread;
mod trace;

pub use audit::*;
pub use boot::*;
pub use container::*;
pub use control::ROOM as COMMAND_ROOM;
pub use drain::*;
pub use fork::*;
pub use host::*;
pub use idle::*;
pub use panic::*;
pub use process::*;
pub use role::*;
pub use sched::*;
pub use stream::*;
pub use thread::*;
pub use trace::Out;
