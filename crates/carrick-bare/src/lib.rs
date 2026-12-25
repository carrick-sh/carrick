//! What the host and the bare guest agree on, and the host's side of a test.
#![cfg_attr(target_os = "none", no_std)]
#![deny(clippy::todo)]
use carrick_arch::{Frame, PAGE};
use carrick_wire::{Atomics, BootRecord, Gpa, MAX_CPUS, wrong};
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64};

#[cfg(not(target_os = "none"))]
mod host;
mod meeting;
pub mod peer;
pub mod switch_cost;
#[cfg(not(target_os = "none"))]
pub use host::*;
pub use meeting::{AtLeast, Comes, Meeting, Stays};
#[cfg(carrick_planted)]
pub mod mistakes;

/// A test's own page, [just below](Shared::at) the free part of RAM. The host asks for one test from the
/// kernel file's list, and each participating CPU records completed rounds in `done[cpu]` (with summary
/// counts in `out`).
///
/// The expected halt and counting rule for each test live beside its name in that list, such as
/// [`TESTS`].
#[repr(C)]
pub struct Shared {
    /// A place in the list.
    pub test: AtomicU32,
    /// How often to repeat it. Each test's rule says what counts as once.
    pub rounds: AtomicU32,
    /// What it wants to report.
    pub out: [AtomicU64; 8],
    /// How many rounds each CPU completed, indexed by `CpuId`.
    pub done: [AtomicU32; MAX_CPUS],
    /// Why it failed, if it halts with anything else.
    pub words_len: AtomicU32,
    pub words: [AtomicU8; 500],
    /// Where in RAM the trap stack is of a CPU that is about to crash, or 0. The CPU does that on this stack and
    /// never comes back, so only the host can still measure it.
    pub trap_stack: AtomicU64,
}
const _: () = assert!(size_of::<Shared>() == 8 + 64 + 4 * MAX_CPUS + 4 + 500 + 8);
/// How long a CPU's trap stack is, in both CPU layers.
pub const TRAP_STACK: usize = 8 << 10;
// SAFETY: every field is an atomic, and the assertion above leaves no room for padding.
unsafe impl Atomics for Shared {}
impl Shared {
    /// Where it is, for both sides. The loader puts whatever starts the machine wants on the last page
    /// before the free ones.
    pub const fn at(record: &BootRecord) -> Gpa {
        const PAGE: u64 = 4096;
        const { assert!(size_of::<Shared>() as u64 <= PAGE) };
        Gpa(record.free_base - PAGE)
    }
}

/// So many rounds of `every_instruction_ends_in_the_kernel` run all that it has once. In one round, a slow CPU would have
/// nothing to count for a long time.
pub const ODD_PARTS: u32 = 64;

/// The memory that `every_instruction_ends_in_the_kernel` gives to its program. It is RAM, so nothing that the program does
/// with it is for the host.
pub fn odd_memory(ram: Frame) -> Frame {
    /// Below all RAM, and no device is there either.
    const NOTHING: Frame = Frame(0x4000_0000 / PAGE as u64);
    if wrong!(AnInstructionLeaves) {
        NOTHING
    } else {
        ram
    }
}
/// The kernel never rings the host's bell because a program wants it.
pub fn rings_for_a_program() -> bool {
    wrong!(AProgramRings)
}
/// Whoever asks which copies a reader is at looks again afterwards, because the reader goes on meanwhile.
pub fn an_old_number_will_do() -> bool {
    wrong!(AnOldNumberWillDo)
}

/// How `passes` verifies completed rounds for a test that expects `HaltCode::DONE`.
/// Every CPU must also report `done[cpu] > 0`, with no exceptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountRule {
    /// Every CPU completes at least `rounds` in `done[cpu]`.
    EachCpu,
    /// CPU 0 completes at least `rounds` in `done[0]`; helpers count at least once in `done[cpu]`.
    FirstCpu,
    /// All CPUs share one pot whose total is in `out[0]` (`>= rounds`); every CPU counts at least
    /// once in `done[cpu]`. Then one may have nothing to do, as long as the pot rises.
    TotalInOut0,
}

/// What a test is expected to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestRule {
    /// Halts with `DONE`, no words, no crash records, and satisfies the [`CountRule`].
    Done(CountRule),
    /// Intentionally halts with `FATAL`.
    Fatal,
}

/// One entry in a kernel file's list: a test's name and the rule it must meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestSpec {
    pub name: &'static str,
    pub rule: TestRule,
}

/// Every test of `carrick-bare`'s own guest, in its order, with its rule beside its name.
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
        name: "bytes_go_as_one_by_one",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "cleared_frames_are_zeros",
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
        name: "a_stack_that_has_gone_is_named",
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
        name: "a_stack_takes_anothers_place",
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
        name: "x86_a_flush_reaches_every_cpu",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "x86_stacks_arent_global",
        rule: TestRule::Done(CountRule::FirstCpu),
    },
    TestSpec {
        name: "x86_every_cpu_starts_with_a_table",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "x86_unknown_interrupt",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "x86_unknown_interrupt_in_a_program",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "a_cpu_flushes_its_own_range",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "control_own_range_not_flushed",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "the_fault_path_answers_a_flush",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "a_leafs_own_stacks_are_measured",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "control_a_stack_too_full",
        rule: TestRule::Fatal,
    },
    TestSpec {
        name: "a_program_cant_read_the_tables_places",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "every_instruction_ends_in_the_kernel",
        rule: TestRule::Done(CountRule::EachCpu),
    },
    TestSpec {
        name: "what_a_switch_costs",
        rule: TestRule::Done(CountRule::EachCpu),
    },
];
