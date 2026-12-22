//! The one file here that names a hypervisor.
use carrick_machine::*;
use std::sync::Arc;
/// What `carrick` needs of a machine that exists, whoever made it.
pub(crate) trait Vm: Send + Sync {
    fn ram(&self) -> &Arc<GuestRam>;
    fn interrupt(&self, cpu: CpuId);
    fn kick(&self, cpu: CpuId);
}
impl<B: Backend> Vm for B {
    fn ram(&self) -> &Arc<GuestRam> {
        Backend::ram(self)
    }
    fn interrupt(&self, cpu: CpuId) {
        Backend::interrupt(self, cpu)
    }
    fn kick(&self, cpu: CpuId) {
        Backend::kick(self, cpu)
    }
}
