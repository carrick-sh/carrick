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
/// The expected halt and counting rule for each test live beside its name in [`TESTS`].
#[repr(C)]
pub struct Shared {
    /// A place in [`TESTS`].
    pub test: AtomicU32,
    /// How often to repeat it. Each test's rule in [`TESTS`] says what counts as once.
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

/// How `passes` verifies completed rounds for a test that expects `HaltCode::DONE`.
/// Every CPU must also report `done[cpu] > 0`, with no exceptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountRule {
    /// Every CPU completes at least `rounds` in `done[cpu]`.
    EachCpu,
    /// CPU 0 completes at least `rounds` in `done[0]`; helpers count at least once in `done[cpu]`.
    FirstCpu,
    /// All CPUs share one pot whose total is in `out[0]` (`>= rounds`); every CPU counts at least
    /// once in `done[cpu]`.
    TotalInOut0,
}

/// What a test in [`TESTS`] is expected to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestRule {
    /// Halts with `DONE`, no words, no crash records, and satisfies the [`CountRule`].
    Done(CountRule),
    /// Intentionally halts with `FATAL`.
    Fatal,
}

/// One entry in [`TESTS`]: its name and the rule it must meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestSpec {
    pub name: &'static str,
    pub rule: TestRule,
}

/// Every test, in the guest's order, with its rule beside its name.
pub const TESTS: &[TestSpec] = &[
    TestSpec {
        name: "user_registers_survive_a_trap",
        rule: TestRule::Done(CountRule::FirstCpu),
    },
    TestSpec {
        name: "kernel_switch_keeps_registers",
        rule: TestRule::Done(CountRule::TotalInOut0),
    },
    TestSpec {
        name: "copy_stops_at_a_hole",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "a_forged_frame_cannot_raise_privilege",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "stack_overflow_is_caught",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "user_access_before_any_space_is_refused",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "null_write_before_any_space_faults",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "concurrent_map_stack_loses_no_table",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "wake_reaches_the_target",
        rule: TestRule::Done(CountRule::FirstCpu),
    },
    TestSpec {
        name: "idle_never_misses_a_wake",
        rule: TestRule::Done(CountRule::FirstCpu),
    },
    TestSpec {
        name: "flush_never_late",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "control_flush_without_flush",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "space_switch_drops_old_mapping",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "rewritten_code_runs_new",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "control_code_without_publish",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "a_parked_cpu_is_flushed",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "control_parked_cpu_not_flushed",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "control_flush_tell_nobody",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "flush_waits_for_readers",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "x86_selectors",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "x86_last_word",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "x86_local_table",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "x86_step_over_syscall",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "x86_flush_storm",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "x86_flush_waits_out_masked_section",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "stack_at_is_where_map_stack_put_it",
        rule: TestRule::Done(CountRule::FirstCpu),
    },
    TestSpec {
        name: "below_a_stack_is_nothing",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "a_cpu_flushes_its_own_range",
        rule: TestRule::Done(CountRule::FirstCpu),
    },
    TestSpec {
        name: "control_own_range_not_flushed",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "a_broken_law_reaches_the_host",
        rule: TestRule::Fatal,
    },
];
