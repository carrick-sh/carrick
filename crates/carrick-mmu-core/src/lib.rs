//! Substrate memory-management unit and page-table management.
//!
//! Provides platform-neutral `no_std` + `alloc` abstractions for hardware
//! page-table construction, walking, modification, and undo journaling.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod aarch64;
pub mod descriptor_refusal;
pub mod live_descriptor_words;
pub mod stage1;
/// The one read of a terminal leaf outside the exact-MM editor (#3232); each
/// ISA's `StableLeaf::read` produces it.
pub use carrick_guest_arch::{LeafMoveRelease, LeafRead};

mod host_backing;
pub mod x86;
pub use host_backing::HostBackingIdentity;

pub mod owner_mmu;
