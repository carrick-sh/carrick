//! The machine on KVM, x86-64.
//!
//! KVM keeps every CPU's interrupt controller and timer, so an idle CPU sleeps in the host's kernel
//! and nothing here runs for it. The guest leaves for this process only to ring, to stop, or by
//! mistake.
//!
//! What can go wrong here builds everywhere, so that the runner can read it. The rest is only for x86-64 Linux.
#![deny(clippy::todo)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod calls;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod cpu;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod kick;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod leave;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod look;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod vm;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use {
    cpu::KvmCpu,
    vm::{Kvm, KvmOptions, brings_images},
};
