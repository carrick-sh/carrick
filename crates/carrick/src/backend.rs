//! Which hypervisor this host has. No other file here names one.
use carrick_machine::{Backend, Bell, CreateError, HostFacts, VmConfig};
use std::sync::Arc;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod here {
    pub(crate) use carrick_kvm::Kvm as Vm;

    /// Linux itself never sends this signal, and signal(7) lists it as unused.
    pub(super) const OWN: carrick_kvm::KvmOptions = carrick_kvm::KvmOptions {
        kick_signal: libc::SIGSTKFLT,
    };
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod here {
    pub(crate) use carrick_hvf::Hvf as Vm;

    pub(super) const OWN: () = ();
}
/// No hypervisor that we know. The soft CPU will take this place.
#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
)))]
mod here {
    use carrick_machine::*;
    use std::sync::Arc;

    /// There is none.
    pub(crate) enum Vm {}
    pub(crate) enum NoCpu {}
    pub(super) const OWN: () = ();

    impl Backend for Vm {
        type Cpu = NoCpu;
        type Options = ();
        const MACHINE: Machine = if cfg!(target_arch = "aarch64") {
            Machine::AARCH64
        } else {
            Machine::X86_64
        };
        fn create(_: &VmConfig, _: (), _: Arc<dyn Bell>) -> Result<(Vm, HostFacts), CreateError> {
            Err(CreateError::Absent)
        }
        fn ram(&self) -> &Arc<GuestRam> {
            match *self {}
        }
        fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
            match *self {}
        }
        fn bind(self: &Arc<Self>, _: Seat, _: &EntryState) -> Result<NoCpu, CpuError> {
            match **self {}
        }
        fn interrupt(&self, _: CpuId) {
            match *self {}
        }
        fn kick(&self, _: CpuId) {
            match *self {}
        }
        fn entry_refusals(&self) -> u64 {
            match *self {}
        }
        fn exits(&self) -> u64 {
            match *self {}
        }
    }
    impl Cpu for NoCpu {
        fn seat(&self) -> &Seated {
            match *self {}
        }
        fn run(&mut self, _: &Sealed) -> Stop {
            match *self {}
        }
        fn registers(&mut self) -> Result<RegisterFile, CpuError> {
            match *self {}
        }
    }
}
pub(crate) use here::Vm;

pub(crate) fn create(cfg: &VmConfig, bell: Arc<dyn Bell>) -> Result<(Vm, HostFacts), CreateError> {
    Vm::create(cfg, here::OWN, bell)
}
