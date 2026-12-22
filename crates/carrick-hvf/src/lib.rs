//! The machine on Apple's hypervisor, arm64. It needs macOS 15, where the hypervisor learned to
//! keep the interrupt controller.
//!
//! It keeps every CPU's controller and timer, so an idle CPU sleeps inside `hv_vcpu_run` and nothing
//! here runs for it. The guest leaves for this process only to ring, to stop, or by mistake.
//!
//! macOS gives a process one machine at a time, and none unless the program is signed with
//! `hv.entitlements`.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]
#![deny(clippy::todo)]

use applevisor_sys::{hv_error_t, hv_return_t};
use std::io;

mod cpu;
mod vm;

pub use cpu::HvfCpu;
pub use vm::Hvf;

fn check(answer: hv_return_t) -> io::Result<()> {
    if answer == hv_error_t::HV_SUCCESS as hv_return_t {
        return Ok(());
    }
    // The header `hv_error.h` says what the number means.
    Err(io::Error::other(format!("the hypervisor said {answer:#x}")))
}
