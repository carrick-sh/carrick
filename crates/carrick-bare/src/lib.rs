//! What the host and the bare guest agree on, and the host's side of a test.
#![cfg_attr(target_os = "none", no_std)]
#![deny(clippy::todo)]
use carrick_wire::Atomics;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64};

#[cfg(not(target_os = "none"))]
mod host;
#[cfg(not(target_os = "none"))]
pub use host::*;

/// In the first free page of RAM. The host asks for one test, and the guest halts when it's over:
/// with [`HaltCode::DONE`](carrick_wire::HaltCode::DONE) if it passed.
#[repr(C)]
pub struct Shared {
    /// A place in [`TESTS`].
    pub test: AtomicU32,
    /// How often to repeat it. Each test says what counts as once.
    pub rounds: AtomicU32,
    /// What it wants to report.
    pub out: [AtomicU64; 8],
    /// How many rounds the test completed. [`passes`] checks that this reached `rounds`.
    pub done: AtomicU32,
    /// Why it failed, if it halts with anything else.
    pub words_len: AtomicU32,
    pub words: [AtomicU8; 496],
}
const _: () = assert!(size_of::<Shared>() == 8 + 64 + 8 + 496);
// SAFETY: every field is an atomic, and the assertion above leaves no room for padding.
unsafe impl Atomics for Shared {}

/// Every test, in the guest's order.
pub const TESTS: &[&str] = &[
    "user_registers_survive_a_trap",
    "kernel_switch_keeps_registers",
    "copy_stops_at_a_hole",
    "a_parked_cpu_is_flushed",
    "control_parked_cpu_not_flushed",
    "flush_never_late",
    "control_flush_tell_nobody",
    "selectors",
    "last_word",
    "local_table",
    "step_over_syscall",
    "flush_storm",
];
