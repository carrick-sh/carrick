//! Starts a machine inside your own process, and runs programs in it.
//!
//! This is an experiment. The programs, their files and their network come with later pieces. What is here
//! starts a kernel file, launches a payload, passes on its output and says how it ended.
//!
//! Your process stays as it was: its signal handlers and masks, its limits, its working directory, its
//! environment, and every descriptor that isn't ours. A machine has a few threads of its own, and they take none of
//! your signals, but for the six that a thread gets for a mistake of its own, such as `SIGSEGV`. On Linux one signal has to be free for them ([`Builder::kick_signal`]). If you lend a program your
//! own output on a Mac, read about `SIGPIPE` at [`Stdio::Inherit`].
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use carrick::{LaunchSpec, Machine, PersonalityName, Stdio, System};
//! use std::time::Duration;
//!
//! let system = System::from_kernel_file(std::fs::read("kernel")?);
//! let machine = Machine::new(system, Duration::from_secs(10))?;
//! let hello = LaunchSpec::new(PersonalityName::of(b"toy"), std::fs::read("hello")?);
//! let program = machine.run(LaunchSpec {
//!     stdout: Stdio::Captured { most: 1 << 20 },
//!     ..hello
//! })?;
//! let output = program.wait_with_output()?;
//! assert!(!output.stdout.cut, "it said more than 1 MiB");
//! machine.shutdown(Duration::ZERO, Duration::from_secs(10))?;
//! # Ok(())
//! # }
//! ```
#![deny(clippy::todo)]
#![deny(missing_docs)]

mod api;
mod backend;
mod clock;
mod images;
mod input;
mod jobs;
mod link;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(test)]
mod model;
mod question;
mod reactor;
mod stdio;
mod tap;
mod threads;

pub use api::*;
pub use carrick_machine::{
    BadKernel, CpuStood, Crash, KernelStood, Note, Noted, Owed, RegisterFile, RingRead, Stand,
    Wreck,
};
#[doc(hidden)]
pub use carrick_wire::Event;
pub use carrick_wire::{End, How, MostThreads, NameTooLong, PersonalityName, StartError};
#[doc(hidden)]
pub use link::{Inside, NotAsked};
pub use stdio::Lent;

use std::sync::{Mutex, MutexGuard, PoisonError};

/// A panic on a CPU's thread ends the machine, and says so. What it had locked is still good for that:
/// whoever changes something here does it in one step.
fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}
