//! Calls that `kvm-ioctls` 0.25.1 doesn't offer on x86-64, or not on this kind of descriptor:
//! - `GET_TSC_KHZ` (`0xaea3`): `kvm-ioctls` 0.25.1 `src/kvm_ioctls.rs:226`
//!   (`ioctl_io_nr!(KVM_GET_TSC_KHZ, KVMIO, 0xa3)`).
//! - `SET_SIGNAL_MASK` (`0x4004_ae8b`): gVisor (Apache-2.0) `gvisor.dev/gvisor/pkg/sentry/platform/kvm`
//!   (`KVM_SET_SIGNAL_MASK = 0x4004ae8b`).
//! - `SET_DEVICE_ATTR` (`0x4018_aee1`): `kvm-ioctls` 0.25.1 `src/kvm_ioctls.rs:277`
//!   (`ioctl_iow_nr!(KVM_SET_DEVICE_ATTR, KVMIO, 0xe1, kvm_device_attr)`).
//! - `GET_DEVICE_ATTR` (`0x4018_aee2`), for a test: `kvm-ioctls` 0.25.1 `src/kvm_ioctls.rs:279`.
//! - `PRE_FAULT_MEMORY` (`0xc040_aed5`): `kvm-bindings` on rust-vmm's main branch (Apache-2.0), `KVM_PRE_FAULT_MEMORY = 3225464533`.
//!   Version 0.14.2 has its argument, and the capability's number.
use std::{io, os::fd::AsRawFd};

pub mod request {
    pub const GET_TSC_KHZ: u32 = 0xaea3;
    pub const SET_SIGNAL_MASK: u32 = 0x4004_ae8b;
    pub const SET_DEVICE_ATTR: u32 = 0x4018_aee1;
    pub const PRE_FAULT_MEMORY: u32 = 0xc040_aed5;
    #[cfg(test)]
    pub const GET_DEVICE_ATTR: u32 = 0x4018_aee2;
}
/// # Safety
/// `argument` is what KVM expects for `request`, down to whatever it points to.
pub unsafe fn ioctl<T>(on: &impl AsRawFd, request: u32, argument: *const T) -> io::Result<u32> {
    // SAFETY: the caller's promise.
    let answer = unsafe { libc::ioctl(on.as_raw_fd(), request as _, argument) };
    u32::try_from(answer).map_err(|_| io::Error::last_os_error())
}
