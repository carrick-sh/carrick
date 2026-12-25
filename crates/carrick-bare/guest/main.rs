//! A guest with no kernel: only what each test needs. The shared tests name no CPU (choosing the
//! leaf here and taking machine code from its `programs` module); `flush_parked` and `x86_probes`
//! carry the x86-64-specific checks.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod boot_guard;
#[cfg(target_os = "none")]
mod code;
#[cfg(target_os = "none")]
mod copies;
#[cfg(target_os = "none")]
mod faults;
#[cfg(target_os = "none")]
mod flush_parked;
#[cfg(target_os = "none")]
mod forged;
#[cfg(target_os = "none")]
mod odd;
#[cfg(target_os = "none")]
mod overflow;
#[cfg(target_os = "none")]
mod registers;
#[cfg(target_os = "none")]
mod smp;
#[cfg(target_os = "none")]
mod stacks;
#[cfg(target_os = "none")]
mod support;
#[cfg(target_os = "none")]
mod switch;
#[cfg(target_os = "none")]
mod switch_cost;
#[cfg(target_os = "none")]
mod x86_probes;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use carrick_cpu_arm64 as leaf;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use carrick_cpu_x86 as leaf;

#[cfg(target_os = "none")]
type Test = (&'static str, fn(&mut support::Cx));

/// In the order of `carrick_bare::TESTS`, checked at build time below.
#[cfg(target_os = "none")]
const TESTS: &[Test] = &[
    ("user_registers_survive_a_trap", registers::survive_a_trap),
    ("kernel_switch_keeps_registers", switch::keeps_registers),
    ("copy_stops_at_a_hole", copies::stop_at_a_hole),
    ("bytes_go_as_one_by_one", copies::as_one_by_one),
    ("cleared_frames_are_zeros", copies::cleared_frames),
    (
        "a_forged_frame_cannot_raise_privilege",
        forged::cannot_raise_privilege,
    ),
    ("stack_overflow_is_caught", overflow::is_caught),
    ("a_stack_that_has_gone_is_named", overflow::has_gone),
    (
        "user_access_before_any_space_is_refused",
        boot_guard::user_access_refused,
    ),
    (
        "null_write_before_any_space_faults",
        boot_guard::null_write_faults,
    ),
    (
        "concurrent_map_stack_loses_no_table",
        boot_guard::concurrent_map_stack,
    ),
    (
        "a_stack_takes_anothers_place",
        smp::a_stack_takes_anothers_place,
    ),
    ("wake_reaches_the_target", smp::wake_reaches_target),
    ("idle_never_misses_a_wake", smp::idle_never_misses_wake),
    ("flush_never_late", smp::flush_never_late),
    (
        "control_flush_without_flush",
        smp::control_flush_without_flush,
    ),
    (
        "space_switch_drops_old_mapping",
        smp::space_switch_drops_old,
    ),
    ("rewritten_code_runs_new", code::rewritten_runs_new),
    (
        "control_code_without_publish",
        code::control_without_publish,
    ),
    ("a_parked_cpu_is_flushed", flush_parked::flushed),
    (
        "control_parked_cpu_not_flushed",
        flush_parked::control_not_flushed,
    ),
    (
        "control_flush_tell_nobody",
        flush_parked::control_unparked_not_flushed,
    ),
    ("flush_waits_for_readers", flush_parked::waits_for_readers),
    ("x86_selectors", x86_probes::selectors),
    ("x86_last_word", x86_probes::last_word),
    ("x86_local_table", x86_probes::local_table),
    ("x86_step_over_syscall", x86_probes::step_over_syscall),
    ("x86_flush_storm", x86_probes::flush_storm),
    (
        "x86_flush_waits_out_masked_section",
        x86_probes::flush_waits_out_masked_section,
    ),
    (
        "x86_a_flush_reaches_every_cpu",
        x86_probes::flush_reaches_every_cpu,
    ),
    ("x86_stacks_arent_global", x86_probes::stacks_arent_global),
    (
        "x86_every_cpu_starts_with_a_table",
        x86_probes::every_cpu_starts_with_a_table,
    ),
    ("x86_unknown_interrupt", x86_probes::unknown_interrupt),
    (
        "x86_unknown_interrupt_in_a_program",
        x86_probes::unknown_interrupt_in_a_program,
    ),
    ("a_cpu_flushes_its_own_range", smp::flushes_own_range),
    (
        "control_own_range_not_flushed",
        smp::control_own_range_not_flushed,
    ),
    (
        "the_fault_path_answers_a_flush",
        faults::path_answers_a_flush,
    ),
    ("a_leafs_own_stacks_are_measured", stacks::are_measured),
    ("control_a_stack_too_full", stacks::control_too_full),
    (
        "a_program_cant_read_the_tables_places",
        x86_probes::tables_places,
    ),
    (
        "every_instruction_ends_in_the_kernel",
        odd::ends_in_the_kernel,
    ),
    ("what_a_switch_costs", switch_cost::measure),
];

#[cfg(target_os = "none")]
const _: () = {
    assert!(TESTS.len() == carrick_bare::TESTS.len());
    let mut i = 0;
    while i < TESTS.len() {
        let (a, b) = (
            TESTS[i].0.as_bytes(),
            carrick_bare::TESTS[i].name.as_bytes(),
        );
        assert!(a.len() == b.len());
        let mut j = 0;
        while j < a.len() {
            assert!(a[j] == b[j]);
            j += 1;
        }
        i += 1;
    }
};

#[cfg(target_os = "none")]
#[used]
#[unsafe(link_section = ".note.carrick")]
static NOTE: carrick_wire::ElfNote = leaf::note([carrick_wire::PersonalityName::of(b"bare"); 4]);

/// The guest only runs in a machine of its own.
#[cfg(not(target_os = "none"))]
fn main() {}
