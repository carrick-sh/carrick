//! The machine on Apple's hypervisor, arm64. It needs macOS 15, where the hypervisor learned to
//! keep the interrupt controller.
//!
//! It keeps every CPU's controller and timer, so an idle CPU sleeps inside `hv_vcpu_run` and nothing
//! here runs for it. The guest leaves for this process only to ring, to stop, or by mistake.
//!
//! macOS gives a process one machine at a time, and none unless the program is signed with
//! `hv.entitlements`.
//!
//! CPU threads stay on macOS's default scheduling policy. Always-on time-constraint threads delayed
//! another program's 1 ms sleep to 3.66–3.70 ms median and 20.8–22.1 ms p99 when 8 guest CPUs
//! computed on an M4 (10 cores, macOS 27.0.1, #4400 run `697140df47`), and an idle wait stays
//! inside `hv_vcpu_run`, so the host cannot toggle the policy around it. With default threads in
//! that run, guest 1 ms alarms arrived late by:
//!
//! - idle between alarms: 433.8–501.4 µs median, 4.7–5.8 ms p99, 10.4–10.6 ms max
//! - busy between alarms: 0.04 µs median, 14.0–15.3 ms p99, 32.2–86.8 ms max
//!
//! If one CPU's thread panics (for example inside `Bell::ring`), `run_cpu` releases its seat and
//! destroys that CPU while unwinding, and the other CPUs keep running until the embedder kicks
//! them.
//!
//! Every [`HvfCpu`] holds an `Arc<Hvf>`, so a CPU is destroyed before `hv_vm_destroy` runs and
//! before guest RAM or images are unmapped, regardless of drop order. Leaking an [`HvfCpu`] with
//! `mem::forget` leaks that `Arc<Hvf>` and keeps the underlying `hv_vcpu_t` alive, so a later kick
//! cannot reach freed memory or another CPU/VM (though macOS requires destroying a vCPU on the
//! thread that created it).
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
