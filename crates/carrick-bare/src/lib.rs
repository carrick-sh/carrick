//! What the host and the bare guest agree on, and the host's side of a test.
#![cfg_attr(target_os = "none", no_std)]
#![deny(clippy::todo)]
use carrick_wire::{Atomics, MAX_CPUS};
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64};

#[cfg(not(target_os = "none"))]
mod host;
#[cfg(not(target_os = "none"))]
pub use host::*;

/// In the first free page of RAM. The host asks for one test from [`TESTS`], and each
/// participating CPU records completed rounds in `done[cpu]` (with summary counts in `out`).
///
/// | Test | Minimum CPUs | Expected halt | `done[cpu]` |
/// |---|---|---|---|
/// | `user_registers_survive_a_trap` | 1 | `DONE` | CPU 0: `>= rounds` interrupted; peers: `>= 1` wakes sent |
/// | `kernel_switch_keeps_registers` | 1 | `DONE` | each CPU: switches completed (`out[0]` total `>= rounds`) |
/// | `copy_stops_at_a_hole` | 1 | `DONE` | every CPU: `rounds` |
/// | `a_forged_frame_cannot_raise_privilege` | 1 | `DONE` | every CPU: `rounds` |
/// | `stack_overflow_is_caught` | 1 | `FATAL` (intentional) | CPU 0: `rounds`; crash `"a kernel stack overflowed"`, `out[1]` = `stack.lowest()` |
/// | `user_access_before_any_space_is_refused` | 1 | `DONE` | every CPU: `rounds` |
/// | `null_write_before_any_space_faults` | 1 | `FATAL` (intentional) | CPU 0: `rounds`; crash `"a fault in the kernel"` at address `0` |
/// | `concurrent_map_stack_loses_no_table` | 2 | `DONE` | every CPU: `rounds` |
/// | `wake_reaches_the_target` | 2 | `DONE` | CPU 0: `rounds`; peers: wakes sent (may be `0` if CPU 0 finishes first; all still join barriers) |
/// | `idle_never_misses_a_wake` | 2 | `DONE` | CPU 0: `rounds`; peers: wakes sent (may be `0` if CPU 0 finishes first; all still join barriers) |
/// | `flush_never_late` | 2 | `DONE` | every CPU: `rounds` |
/// | `control_flush_without_flush` | 2 | `FATAL` (intentional) | written until panic (`words` non-empty, no crash record) |
/// | `space_switch_drops_old_mapping` | 1 | `DONE` | every CPU: `rounds` |
/// | `rewritten_code_runs_new` | 1 | `DONE` | every CPU: `rounds` |
/// | `control_code_without_publish` | 1 | `FATAL` (on non-coherent icache) | written until panic (`words` non-empty, no crash record) |
#[repr(C)]
pub struct Shared {
    /// A place in [`TESTS`].
    pub test: AtomicU32,
    /// How often to repeat it. Each test says what counts as once.
    pub rounds: AtomicU32,
    /// What it wants to report.
    pub out: [AtomicU64; 8],
    /// How many rounds each CPU completed, indexed by `CpuId`.
    pub done: [AtomicU32; MAX_CPUS],
    /// Why it failed, if it halts with anything else.
    pub words_len: AtomicU32,
    pub words: [AtomicU8; 500],
}
const _: () = assert!(size_of::<Shared>() == 8 + 64 + 4 * MAX_CPUS + 4 + 500);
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
    "a_parked_cpu_is_flushed",
    "control_parked_cpu_not_flushed",
    "control_flush_tell_nobody",
    "flush_waits_for_readers",
    "x86_selectors",
    "x86_last_word",
    "x86_local_table",
    "x86_step_over_syscall",
    "x86_flush_storm",
    "x86_flush_waits_out_masked_section",
];
