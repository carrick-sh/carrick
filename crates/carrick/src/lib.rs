//! Starts a machine inside your own process, and runs programs in it.
//!
//! This is an experiment. The programs, their files and their network come with later pieces. What is here
//! starts a kernel file, launches a payload, keeps its output and says how it ended.
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use carrick::{LaunchSpec, Machine, PersonalityName, Stdio, System};
//!
//! let machine = Machine::new(System::from_kernel_file(std::fs::read("kernel")?))?;
//! let program = machine.run(LaunchSpec {
//!     personality: PersonalityName::new("toy"),
//!     payload: std::fs::read("hello")?,
//!     stdout: Stdio::Captured,
//!     stderr: Stdio::Null,
//! })?;
//! let output = program.wait_with_output()?;
//! machine.shutdown(std::time::Duration::ZERO)?;
//! # Ok(())
//! # }
//! ```
#![deny(clippy::todo)]

mod api;
mod backend;
mod jobs;
mod link;
#[cfg(carrick_planted)]
pub mod mistakes;

pub use api::*;
pub use carrick_machine::{BadKernel, Crash, RegisterFile, Wreck};
pub use carrick_wire::{End, How, PersonalityName, StartError};

use std::sync::{Mutex, MutexGuard, PoisonError};

/// A panic on a CPU's thread ends the machine, and says so. What it had locked is still good for that:
/// whoever changes something here does it in one step.
fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}
