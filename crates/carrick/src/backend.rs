//! Which hypervisor this host has. No other file here names one.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod here {
    pub(crate) use carrick_kvm::Kvm as Vm;
    use carrick_machine::{Backend, Bell, CreateError, HostFacts, VmConfig};
    use std::sync::Arc;

    /// Linux itself never sends this signal, and signal(7) lists it as unused.
    const UNUSED: i32 = libc::SIGSTKFLT;
    pub(crate) fn create(
        cfg: &VmConfig,
        kick_signal: Option<i32>,
        bell: Arc<dyn Bell>,
    ) -> Result<(Vm, HostFacts), CreateError> {
        let kick_signal = kick_signal.unwrap_or(UNUSED);
        Vm::create(cfg, carrick_kvm::KvmOptions { kick_signal }, bell)
    }
}
/// Linux on arm64 has KVM only now and then, and we have no backend for it there. So its CPUs are threads.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod here {
    use carrick_machine::{Backend, Bell, CreateError, HostFacts, VmConfig};
    pub(crate) use carrick_soft_arm64::Soft as Vm;
    use std::sync::Arc;

    /// A thread stops its CPU without a signal.
    pub(crate) fn create(
        cfg: &VmConfig,
        _: Option<i32>,
        bell: Arc<dyn Bell>,
    ) -> Result<(Vm, HostFacts), CreateError> {
        Vm::create(cfg, (), bell)
    }
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod here {
    pub(crate) use carrick_hvf::Hvf as Vm;
    use carrick_machine::{Backend, Bell, CreateError, HostFacts, VmConfig};
    use std::sync::Arc;

    /// It stops a CPU without a signal.
    pub(crate) fn create(
        cfg: &VmConfig,
        _: Option<i32>,
        bell: Arc<dyn Bell>,
    ) -> Result<(Vm, HostFacts), CreateError> {
        Vm::create(cfg, (), bell)
    }
}
/// Nothing that we know. x86-64's soft CPU isn't a backend yet.
#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
)))]
mod here {
    use carrick_machine::*;
    use std::sync::Arc;

    /// There is none.
    pub(crate) enum Vm {}
    pub(crate) enum NoCpu {}
    pub(crate) fn create(
        cfg: &VmConfig,
        _: Option<i32>,
        bell: Arc<dyn Bell>,
    ) -> Result<(Vm, HostFacts), CreateError> {
        Vm::create(cfg, (), bell)
    }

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
        fn now(&self) -> Ticks {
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
        fn entry_moves(&self) -> u64 {
            match *self {}
        }
        fn image_misses(&self) -> u64 {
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
pub(crate) use here::{Vm, create};

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod look {
    use super::Vm;
    use crate::link::NotAsked;
    use carrick_machine::{CpuId, Ended, LooksAtCpus, Sees};
    use std::sync::Arc;

    /// Asks these CPUs where they are, all in one round.
    pub(crate) fn ask(
        vm: &Vm,
        cpus: impl Iterator<Item = CpuId>,
        to: &Arc<dyn Sees>,
    ) -> Result<Ended, NotAsked> {
        Ok(vm.ask(cpus, to))
    }
    /// Whatever hasn't been answered yet was too late.
    pub(crate) fn asks_no_more(vm: &Vm) -> Ended {
        vm.lookout().close()
    }
}
/// The soft CPU can't say it yet.
#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
)))]
mod look {
    use super::Vm;
    use crate::link::NotAsked;
    use carrick_machine::{CpuId, Ended, Sees};
    use carrick_wire::wrong;
    use std::sync::Arc;

    pub(crate) fn ask(
        _: &Vm,
        _: impl Iterator<Item = CpuId>,
        _: &Arc<dyn Sees>,
    ) -> Result<Ended, NotAsked> {
        if wrong!(ASoftCpuTakesAQuestion) {
            return Ok(Ended::default());
        }
        Err(NotAsked::NotOnThisHost)
    }
    pub(crate) fn asks_no_more(_: &Vm) -> Ended {
        Ended::default()
    }
}
pub(crate) use look::{ask, asks_no_more};
