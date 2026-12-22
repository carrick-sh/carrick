//! What the host and the bare guest agree on.
#![no_std]
#![deny(clippy::todo)]
use carrick_wire::Atomics;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64};

/// In the first free page of RAM. The host asks for one test from [`TESTS`], and the guest reports
/// completed rounds in `out[0]` and `done`.
///
/// Most tests halt with [`HaltCode::DONE`](carrick_wire::HaltCode::DONE) on pass. Four halt with
/// [`HaltCode::FATAL`](carrick_wire::HaltCode::FATAL) on purpose:
/// - `stack_overflow_is_caught` (crash record `"a kernel stack overflowed"`, `out[1]` holds the
///   lowest mapped address of the stack)
/// - `null_write_before_any_space_faults` (crash record `"a fault in the kernel"` at address 0)
/// - `control_flush_without_flush` (panic message in `words`, no crash record)
/// - `control_code_without_publish` (panic message in `words`, no crash record)
///
/// Five tests require at least 2 CPUs: `concurrent_map_stack_loses_no_table`,
/// `wake_reaches_the_target`, `idle_never_misses_a_wake`, `flush_never_late`, and
/// `control_flush_without_flush`. The two code rows (`rewritten_code_runs_new` and
/// `control_code_without_publish`) run on 1 CPU or more.
#[repr(C)]
pub struct Shared {
    /// A place in [`TESTS`].
    pub test: AtomicU32,
    /// How often to repeat it. Each test says what counts as once.
    pub rounds: AtomicU32,
    /// What it wants to report.
    pub out: [AtomicU64; 8],
    /// How many rounds the test completed. The host checks that this reached `rounds`.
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
    "rewritten_code_runs_new",
    "control_code_without_publish",
];
