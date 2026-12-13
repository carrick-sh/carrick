//! carrick-vmm-kvm: the Linux/KVM VMM backend.
//!
//! Provides the Linux/KVM VMM backend for carrick. The aarch64 lane owns the
//! KVM machine/vCPU wrappers and aarch64-specific bring-up/trap pieces; the
//! x86_64 lane plugs KVM into the shared `carrick-x86` engine. All hypervisor
//! code is `cfg(target_os = "linux")`; on any other host this crate is
//! intentionally empty.
//!
//! The Linux host-OS glue that used to live here (the native epoll
//! `EventMultiplexer` and the `host_to_linux_errno` identity hook) was split
//! out into the VMM-agnostic `carrick-host-linux` crate; carrick-runtime wires
//! both together under the `platform-linux` feature.
#![cfg(target_os = "linux")]

/// Probe the backend device without opening it. ENOENT alone means absent;
/// other errors leave the hardware backend selected to report the real error.
pub fn device_status() -> std::io::Result<()> {
    carrick_host::host_facts::linux_metadata(carrick_host::host_facts::LinuxMetadataTarget::Device(
        "/dev/kvm",
    ))
    .map(|_| ())
}

pub mod guest_setup;
pub mod kvm;
pub mod kvm_fork_coord;
pub mod kvm_futex;
pub mod kvm_kicker;
pub mod kvm_signal_backend;
pub mod kvm_xsig;

pub use kvm_signal_backend::KvmGlue;
/// The KVM lane's [`HostSignalBridge`](carrick_hal::HostSignalBridge): the
/// shared kick+futex body over this lane's glue (identity signal numbering,
/// `SIGRTMIN` kick, `SIGRTMIN+1` xsignal nudge).
pub type KvmHostSignal = carrick_hal::GenericHostSignalBridge<KvmGlue>;
// `KvmSignalArrival` was byte-identical to bhyve's; both collapsed into the
// shared `carrick_hal::GenericSignalArrival` (kicker + futex wake). The KVM run
// loop constructs that directly, so this backend has no SignalArrival module.
pub mod timer_delivery;

// aarch64-only modules: the MMIO-sentinel trap engine and the aarch64 standalone
// run-elf loop all use ARM-specific KVM APIs (KVM_GET/SET_ONE_REG, ARM sysregs,
// EL1 vector, vDSO vvar) that do not exist on x86_64.  The x86_64 analogues live
// in the cfg(x86_64) stubs below.
// The KVM aarch64 lane on the shared `carrick-aarch64` scaffold (Stage 2-KVM):
// `KvmAarch64Vmm`/`impl Aarch64Vcpu for KvmVcpu` + `bring_up` →
// `Aarch64EngineCore<KvmAarch64Vmm>`. Replaces the hand-rolled `KvmTrapEngine`.
#[cfg(target_arch = "aarch64")]
pub mod kvm_aarch64_engine;
#[cfg(target_arch = "aarch64")]
pub mod run_elf;
#[cfg(target_arch = "aarch64")]
pub mod trap_engine;

pub use kvm::{KvmVcpu, KvmVm};
pub use kvm_fork_coord::KvmSignalPumpControl;
pub use kvm_futex::{KvmFutex, make_kvm_futex};
pub use kvm_kicker::{KvmKickHandle, KvmKicker, install_kvm_kick_handler};
pub use timer_delivery::KvmTimerDelivery;

#[cfg(target_arch = "aarch64")]
pub use kvm_aarch64_engine::{KvmAarch64Engine, KvmAarch64Vmm, bring_up as aarch64_bring_up};
#[cfg(target_arch = "aarch64")]
pub use run_elf::run_elf_kvm;
#[cfg(target_arch = "aarch64")]
pub use trap_engine::KvmTrapEngine;

#[cfg(target_arch = "x86_64")]
pub mod carrier_cpu;

#[cfg(target_arch = "x86_64")]
pub mod carrier_memory;

#[cfg(target_arch = "x86_64")]
pub mod cpl0_boot;

#[cfg(target_arch = "x86_64")]
#[cfg(target_arch = "x86_64")]
pub mod carrier_interrupts;

// x86_64 KVM backend modules.
// Compiled only on Linux x86_64 — invisible to the aarch64 build.
#[cfg(target_arch = "x86_64")]
pub mod guest_setup_x86;
// The KVM x86 lane on the shared `carrick-x86` scaffold (portability S4-KVM):
// `KvmVmm`/`impl X86Vcpu for KvmVcpu` + `bring_up` → `X86EngineCore<KvmVmm>`.
// Replaces the hand-rolled `KvmX86TrapEngine`.
#[cfg(target_arch = "x86_64")]
pub mod kvm_x86_engine;
#[cfg(target_arch = "x86_64")]
pub mod run_elf_x86;
