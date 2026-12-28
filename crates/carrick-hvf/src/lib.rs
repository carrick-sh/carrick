//! The machine on Apple's hypervisor, arm64. It needs macOS 15, where the hypervisor learned to
//! keep the interrupt controller.
//!
//! It keeps every CPU's controller and timer, so an idle CPU sleeps inside `hv_vcpu_run` and nothing
//! here runs for it. The guest leaves for this process only to ring, to stop, or by mistake.
//!
//! macOS gives a process one machine at a time, and none unless the program is signed with
//! `hv.entitlements`.
//!
//! CPU threads stay on macOS's default scheduling policy (ruling on #4419). On a busy M4 (10 cores,
//! macOS 27.0.1, #4400 run `697140df47`, with ten other threads keeping all ten cores busy),
//! always-on time-constraint threads made another program's 1 ms sleep end 3.66–3.70 ms late at
//! the median (about 4.7 ms total) and 20.8–22.1 ms late at the 99th percentile; with default
//! threads it ended 0.5 ms late. Guest alarms at random intervals from 0.25 to 2 ms with default
//! threads in that run arrived late by:
//!
//! - idle between alarms: 433.8–501.4 µs median, 4.7–5.8 ms p99, 10.4–10.6 ms max
//! - busy between alarms: 0.04 µs median, 14.0–15.3 ms p99, 32.2–86.8 ms max
//!
//! An embedder reads `carrick`, not this crate, so piece 1.4 has to carry this limit over.
//!
//! If one CPU's thread panics while running (for example inside `Bell::ring`),
//! `carrick_machine::run_cpu` ends the machine on every backend, kicks every other CPU, and waits
//! until all have left before destroying any CPU. That matches Apple's `hv_gic_create` guidance to
//! destroy vCPUs only when tearing down the virtual machine.
//!
//! Every `HvfCpu` holds an `Arc<Hvf>`, so a CPU is destroyed before `hv_vm_destroy` runs and
//! before guest RAM or images are unmapped, regardless of drop order. Leaking an `HvfCpu` with
//! `mem::forget` leaks that `Arc<Hvf>`, so this process can never create another machine
//! (`Hvf::create` returns `Err(CreateError::OnePerProcess)`). `carrick_machine::Kick`'s thread-exit guard
//! clears the handle when the thread ends. On an M4 probe (macOS 27), the next CPU received handle
//! `1` (not leaked handle `0`) and a kick for the leaked CPU did not reach it, though macOS does
//! not document calling `hv_vcpus_exit` after a CPU's thread has exited.
#![deny(clippy::todo)]

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use applevisor_sys::{hv_error_t, hv_return_t};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use std::io;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod cpu;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod look;
/// For measuring only: 0 looks for no question, 1 takes the lock at each entry, 2 is the flag.
pub static WAY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(2);
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod vm;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use {cpu::HvfCpu, vm::Hvf};

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn check(answer: hv_return_t) -> io::Result<()> {
    if answer == hv_error_t::HV_SUCCESS as hv_return_t {
        return Ok(());
    }
    // The header `hv_error.h` says what the number means.
    Err(io::Error::other(format!("the hypervisor said {answer:#x}")))
}
