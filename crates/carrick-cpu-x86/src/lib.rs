//! The guest's own x86-64 CPU: how a program is entered and left, how kernel threads switch, page
//! tables, interrupts, flushes, and the first instructions of a kernel file.
//!
//! It needs the CPU that `carrick-cpu-model` shows, with an x2APIC. What only describes the CPU
//! builds everywhere, the rest only for it.
#![no_std]
#![deny(clippy::todo)]

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod cpu;
#[doc(hidden)]
pub mod flush_protocol;
#[cfg(carrick_planted)]
pub mod mistakes;
mod note;
#[cfg(all(target_os = "none", target_arch = "x86_64", feature = "programs"))]
pub mod programs;
mod pte;
mod regs;
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
mod trap;

/// What `carrick_kernel::kernel!` calls it, whichever CPU it is.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub use cpu::X86 as Cpu;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub use cpu::{Flushing, Root, X86};
pub use note::note;
pub use pte::Pte;
#[cfg(target_arch = "x86_64")]
pub use regs::features;
pub use regs::{Extra, Regs};

/// Where RAM starts, and the kernel file with it.
const RAM: u64 = 4 << 30;
/// How much of the file is code and constants, in blocks of 2 MiB. `kernel.ld` goes by it, and checks it. What the code leaves of them is lost for
/// the machine's programs. So only a kernel with planted mistakes has a third one: with all of them it needs more than 4 MiB.
const CODE_BLOCKS: u64 = if cfg!(carrick_planted) { 3 } else { 2 };
