//! A guest with no kernel: only what each test needs. It names no CPU, apart from choosing the leaf
//! here. The leaf's `programs` module supplies the machine code.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod copies;
#[cfg(target_os = "none")]
mod flush_parked;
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

/// In the order of `carrick_bare::TESTS`.
#[cfg(target_os = "none")]
const TESTS: &[fn(&mut support::Cx)] = &[
    registers::survive_a_trap,
    switch::keeps_registers,
    copies::stop_at_a_hole,
    flush_parked::flushed,
    flush_parked::control_not_flushed,
    flush_parked::unparked_flushed,
    flush_parked::control_unparked_not_flushed,
];

#[cfg(target_os = "none")]
#[used]
#[unsafe(link_section = ".note.carrick")]
static NOTE: carrick_wire::ElfNote = leaf::note([carrick_wire::PersonalityName::new("bare"); 4]);

/// The guest only runs in a machine of its own.
#[cfg(not(target_os = "none"))]
fn main() {}
