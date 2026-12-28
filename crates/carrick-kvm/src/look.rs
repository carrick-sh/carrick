//! Where a CPU is just now, for whoever samples the kernel (#5429).
//!
//! The signal of a kick brings the CPU out, and its own thread reads the registers. While nobody asks, nothing of this runs: only a `KVM_RUN` that
//! a signal has ended looks for a question. No interrupt comes this way, because those wait in KVM's own controller, and a CPU that slept goes
//! on sleeping.
use crate::{Kvm, KvmCpu};
use carrick_machine::{
    CpuError, CpuId, KernelVa, Lookout, LooksAtCpus, Registers, Seen, TableRegister,
};
use kvm_bindings::KVM_MP_STATE_HALTED;
use std::io;

impl LooksAtCpus for Kvm {
    fn lookout(&self) -> &Lookout {
        &self.lookout
    }
    fn come_out(&self, cpu: CpuId) -> bool {
        self.kick_of(cpu).only_interrupt()
    }
}
impl KvmCpu {
    /// On its own thread, while it's out of the guest.
    pub(crate) fn sees(&self) -> Result<Seen, CpuError> {
        self.is_at().map_err(CpuError)
    }
    fn is_at(&self) -> io::Result<Seen> {
        if self.cpu.get_mp_state()?.mp_state == KVM_MP_STATE_HALTED {
            return Ok(Seen::Idle);
        }
        let now = self.cpu.get_regs()?;
        // No program runs in the upper half, and our kernel has nothing in the lower one.
        let at = KernelVa(now.rip);
        if !at.is_kernels() {
            return Ok(Seen::InAProgram);
        }
        // In the order of the System V ABI for x86-64, figure 3.36, from 0 on.
        let numbered = [
            now.rax, now.rdx, now.rcx, now.rbx, now.rsi, now.rdi, now.rbp, now.rsp, now.r8, now.r9,
            now.r10, now.r11, now.r12, now.r13, now.r14, now.r15,
        ];
        let mut registers = Registers::at(at);
        for (which, value) in (0..).map(TableRegister).zip(numbered) {
            registers.set(which, value);
        }
        Ok(Seen::InTheKernel(Box::new(registers)))
    }
}
