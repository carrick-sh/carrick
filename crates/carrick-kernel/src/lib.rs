//! The kernel's core: threads, processes, requests to the host, and streams.
//!
//! It serves every personality through the traits in `role`, and never asks which one it has.
#![cfg_attr(not(any(test, feature = "model")), no_std)]

mod audit;
mod bells;
mod board;
mod boot;
mod clock_page;
mod container;
mod control;
mod description;
mod drain;
mod fork;
pub mod half;
mod halt;
mod hidden;
mod host;
mod idle;
mod job;
mod kernel_file;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(any(test, feature = "model"))]
#[doc(hidden)]
pub mod model;
/// The model compiles Linux's family, which knows this crate by its name.
#[cfg(test)]
extern crate self as carrick_kernel;
pub mod lookout;
pub mod operations;
mod panic;
mod parts;
mod picker;
pub mod pipe;
mod process;
mod random;
mod role;
mod sched;
pub mod shown;
mod sleepers;
mod stream;
mod thread;
mod time;
mod trace;
mod turn;
mod waiting;
mod worked;

pub use audit::*;
pub use board::Board;
pub use boot::*;
pub use clock_page::{ClockFace, ClockMemory, ClockPage, ClockPages, Halves, Shows};
pub use container::*;
pub use control::ROOM as COMMAND_ROOM;
pub use description::Description;
pub use drain::*;
pub use fork::*;
pub use halt::*;
pub use hidden::*;
pub use host::*;
pub use idle::*;
pub use kernel_file::file;
pub use panic::*;
pub use parts::{LosesMany, Parted};
pub use process::*;
pub use role::*;
pub use sched::*;
pub use sleepers::*;
pub use stream::*;
pub use thread::*;
pub use time::{Moment, Now, WallWaitGuard, WallWaiters};
pub use waiting::{RegWord, WaitTurn, WaitingAt, WaitingIn};
pub use worked::{HowOften, Spent, Switches, Usage, Used};
