//! What the host and the guest kernel agree on. The only code that both sides compile.
//!
//! It has no word for a thread, a wait, a signal or an address space (OWNER).
#![no_std]
#![expect(unused_variables, reason = "the bodies are still `todo!()`")]

pub mod arm64;
mod boot;
mod end;
mod racy;
mod slot;
pub mod x86;

pub use boot::*;
pub use end::*;
pub use racy::*;
pub use slot::*;
