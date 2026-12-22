//! Runs a small virtual machine inside this process.
mod api;
mod backend;
mod link;
mod stdio;
pub use api::*;
pub use carrick_machine::{Crash, RegisterFile, Wreck};
pub use carrick_wire::{End, How, PersonalityName, StartError};
pub use stdio::Stdio;
