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
    "a_forged_frame_cannot_raise_privilege",
    "stack_overflow_is_caught",
    "user_access_before_any_space_is_refused",
    "null_write_before_any_space_faults",
    "concurrent_map_stack_loses_no_table",
    "wake_reaches_the_target",
    "idle_never_misses_a_wake",
    "flush_never_late",
    "control_flush_without_flush",
    "space_switch_drops_old_mapping",
];
