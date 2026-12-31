//! The guest's own arm64 CPU: how a program is entered and left, how kernel threads switch, page
//! tables, interrupts, flushes, and the first instructions of a kernel file.
//!
//! It needs an ARMv8.1 CPU (atomic instructions, and a kernel that can't touch programs' memory by
//! accident) with a GICv3. What only describes the CPU builds everywhere, the rest only for it.
#![no_std]
#![deny(clippy::todo)]

#[cfg(all(
    target_os = "none",
    target_arch = "aarch64",
    not(target_feature = "lse")
))]
compile_error!(
    "The arm64 kernel needs `-C target-feature=+lse`. `.cargo/config.toml` says so, but `RUSTFLAGS` replaces that."
);

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
mod cpu;
#[cfg(carrick_planted)]
pub mod mistakes;
mod note;
#[cfg(all(target_os = "none", target_arch = "aarch64", feature = "programs"))]
pub mod programs;
mod pte;
mod regs;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
mod trap;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
mod zeros;

/// What `carrick_kernel::kernel!` calls it, whichever CPU it is.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub use cpu::Arm64 as Cpu;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub use cpu::{Arm64, Flushing, Root};
pub use note::note;
pub use pte::Pte;
pub use regs::{Extra, Regs};

/// Where RAM starts, and the kernel file with it.
const RAM: u64 = 4 << 30;
/// How much of the file is code and constants, in blocks of 2 MiB. `kernel.ld` goes by it, and checks it. What the code leaves of them is lost for
/// the machine's programs. So only a kernel with planted mistakes has a third one: with all of them it needs more than 4 MiB.
const CODE_BLOCKS: u64 = if cfg!(carrick_planted) { 3 } else { 2 };
