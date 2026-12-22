//! The machine on KVM, x86-64.
//!
//! KVM keeps every CPU's interrupt controller and timer, so an idle CPU sleeps in the host's kernel
//! and nothing here runs for it. The guest leaves for this process only to ring, to stop, or by
//! mistake.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![deny(clippy::todo)]

use std::{io, os::fd::AsRawFd};

mod cpu;
mod kick;
mod vm;

pub use cpu::KvmCpu;
pub use vm::{Kvm, KvmOptions};

/// Three calls that `kvm-ioctls` doesn't offer on x86-64, or not on this kind of descriptor. The
/// numbers follow from the KVM API's documentation.
mod request {
    pub const GET_TSC_KHZ: u32 = 0xaea3;
    pub const SET_SIGNAL_MASK: u32 = 0x4004_ae8b;
    pub const SET_DEVICE_ATTR: u32 = 0x4018_aee1;
}
/// # Safety
/// `argument` is what KVM expects for `request`, down to whatever it points to.
unsafe fn ioctl<T>(on: &impl AsRawFd, request: u32, argument: *const T) -> io::Result<u32> {
    // SAFETY: the caller's promise.
    let answer = unsafe { libc::ioctl(on.as_raw_fd(), request as _, argument) };
    u32::try_from(answer).map_err(|_| io::Error::last_os_error())
}
