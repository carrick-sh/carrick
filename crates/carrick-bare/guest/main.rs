//! A guest with no kernel: only what each test needs. It names no CPU, apart from choosing the leaf
//! here. The leaf's `programs` module supplies the machine code.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod copies;
#[cfg(target_os = "none")]
mod flush_parked;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod probes;
#[cfg(target_os = "none")]
mod registers;
#[cfg(target_os = "none")]
mod support;
#[cfg(target_os = "none")]
mod switch;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use carrick_cpu_arm64 as leaf;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use carrick_cpu_x86 as leaf;

/// In the order of `carrick_bare::TESTS`, checked at build time below.
#[cfg(target_os = "none")]
const TESTS: &[(&str, fn(&mut support::Cx))] = &[
    ("user_registers_survive_a_trap", registers::survive_a_trap),
    ("kernel_switch_keeps_registers", switch::keeps_registers),
    ("copy_stops_at_a_hole", copies::stop_at_a_hole),
    ("a_parked_cpu_is_flushed", flush_parked::flushed),
    (
        "control_parked_cpu_not_flushed",
        flush_parked::control_not_flushed,
    ),
    ("flush_never_late", flush_parked::unparked_flushed),
    (
        "control_flush_tell_nobody",
        flush_parked::control_unparked_not_flushed,
    ),
    ("selectors", probes::selectors),
    ("last_word", probes::last_word),
    ("local_table", probes::local_table),
    ("step_over_syscall", probes::step_over_syscall),
    ("flush_storm", probes::flush_storm),
];

#[cfg(target_os = "none")]
const _: () = {
    assert!(TESTS.len() == carrick_bare::TESTS.len());
    let mut i = 0;
    while i < TESTS.len() {
        let (a, b) = (TESTS[i].0.as_bytes(), carrick_bare::TESTS[i].as_bytes());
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
static NOTE: carrick_wire::ElfNote = leaf::note([carrick_wire::PersonalityName::new("bare"); 4]);

/// The guest only runs in a machine of its own.
#[cfg(not(target_os = "none"))]
fn main() {}
