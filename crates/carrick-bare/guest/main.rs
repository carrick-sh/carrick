//! A guest with no kernel: only what each test needs. It names no CPU, apart from choosing the leaf
//! here. The leaf's `programs` module supplies the machine code.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod boot_guard;
#[cfg(target_os = "none")]
mod copies;
#[cfg(target_os = "none")]
mod forged;
#[cfg(target_os = "none")]
mod overflow;
#[cfg(target_os = "none")]
mod registers;
#[cfg(target_os = "none")]
mod smp;
#[cfg(target_os = "none")]
mod support;
#[cfg(target_os = "none")]
mod switch;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use carrick_cpu_arm64 as leaf;

/// In the order of `carrick_bare::TESTS`.
#[cfg(target_os = "none")]
const TESTS: &[fn(&mut support::Cx)] = &[
    registers::survive_a_trap,
    switch::keeps_registers,
    copies::stop_at_a_hole,
    forged::cannot_raise_privilege,
    overflow::is_caught,
    boot_guard::user_access_refused,
    boot_guard::null_write_faults,
    boot_guard::concurrent_map_stack,
    smp::wake_reaches_target,
    smp::idle_never_misses_wake,
    smp::flush_never_late,
    smp::control_flush_without_flush,
    smp::space_switch_drops_old,
];

#[cfg(target_os = "none")]
#[used]
#[unsafe(link_section = ".note.carrick")]
static NOTE: carrick_wire::ElfNote = leaf::note([carrick_wire::PersonalityName::new("bare"); 4]);

/// The guest only runs in a machine of its own.
#[cfg(not(target_os = "none"))]
fn main() {}
