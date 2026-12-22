//! What the host and the bare guest agree on.
#![no_std]
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64};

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
    /// Why it failed, if it halts with anything else.
    pub words_len: AtomicU32,
    pub words: [AtomicU8; 500],
}

/// Every test, in the guest's order.
pub const TESTS: &[&str] = &[
    "user_registers_survive_a_trap",
    "kernel_switch_keeps_registers",
    "copy_stops_at_a_hole",
];
