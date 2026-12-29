//! Where a CPU is just now, for whoever samples the kernel (#5429).
//!
//! The signal of a kick brings the CPU out, and its own thread reads the registers. While nobody asks, nothing of this runs: only a `KVM_RUN` that
//! a signal has ended looks for a question. No interrupt comes this way, because those wait in KVM's own controller, and a CPU that slept goes
//! on sleeping.
use crate::{Kvm, KvmCpu};
use carrick_machine::{
    CpuError, CpuId, KernelVa, Lookout, LooksAtCpus, Registers, Seen, TableRegister,
};
use carrick_wire::wrong;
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
/// Intel's manual, volume 3A, 5.5: the level that a CPU runs at is in the lowest two bits of CS. The kernel's is 0.
const LEVEL: u16 = 3;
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
        // Its address wouldn't do: a program that jumps into the kernel's half stands there until the fault comes.
        let level = if wrong!(TheAddressSaysWhoRuns) {
            u16::from(now.rip >> 63 == 0)
        } else {
            self.cpu.get_sregs()?.cs.selector & LEVEL
        };
        if level != 0 {
            return Ok(Seen::InAProgram);
        }
        // In the order of the System V ABI for x86-64, figure 3.36, from 0 on.
        let numbered = [
            now.rax, now.rdx, now.rcx, now.rbx, now.rsi, now.rdi, now.rbp, now.rsp, now.r8, now.r9,
            now.r10, now.r11, now.r12, now.r13, now.r14, now.r15,
        ];
        let mut registers = Registers::at(KernelVa(now.rip));
        for (which, value) in (0..).map(TableRegister).zip(numbered) {
            registers.set(which, value);
        }
        Ok(Seen::InTheKernel(Box::new(registers)))
    }
}
