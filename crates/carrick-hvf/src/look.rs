//! Where a CPU is just now, for whoever samples the kernel (#5429).
//!
//! `hv_vcpus_exit` brings the CPU out, and its own thread reads the registers: Apple allows that nowhere else. While nobody asks, a look costs
//! each entry one load.
//!
//! **A look takes nobody's kick and nobody's wake.** `wanted` alone says that somebody has kicked the CPU. A look neither sets it nor takes it. An
//! interrupt never passes through this process: it waits in the hypervisor's controller, and ends the next WFI at once.
//!
//! **An exit only makes the CPU come out, and says nothing.** The CPU looks for a question and for a kick before every entry, whatever the last
//! run ended for. So it doesn't matter if one exit serves both, or if a run that ends for a ring uses it up.
//!
//! **It ends the sleep of an idle CPU,** which then stands right behind its WFI (measured 2,000 times out of 2,000 on an M4). Arm lets a WFI
//! end for any reason, so whoever sleeps looks again whether there is work, and our kernel does. The hypervisor doesn't say that a CPU slept.
//! So this never answers [`Seen::Idle`]: whoever knows the kernel's image finds the place at its WFI, or right behind it.
use crate::{Hvf, HvfCpu, check};
use applevisor_sys::{hv_reg_t::*, hv_sys_reg_t::*, *};
use carrick_machine::{
    CpuError, CpuId, KernelVa, Lookout, LooksAtCpus, Registers, Seen, TableRegister,
};
use carrick_wire::wrong;
use std::{
    io,
    sync::atomic::{Ordering::SeqCst, fence},
};

impl LooksAtCpus for Hvf {
    fn lookout(&self) -> &Lookout {
        &self.lookout
    }
    fn come_out(&self, cpu: CpuId) -> bool {
        // Before the exit, as a kick sets `wanted`: the run that ends for it, or that uses it up, has the CPU look here.
        if let Some(asked) = self.asked.get(cpu.0 as usize) {
            asked.store(true, SeqCst);
            fence(SeqCst);
        }
        let mut sent = 0;
        let listens = self.kick_of(cpu).only_interrupt(|handle| {
            // SAFETY: as in `kick`: the CPU can't go while this runs.
            sent = unsafe { hv_vcpus_exit(&handle, 1) };
        });
        let sent = check(sent);
        debug_assert!(sent.is_ok(), "{sent:?}");
        listens
    }
}

/// Bits of `CPSR`: which level the CPU is at, and whether it uses that level's own stack pointer (Arm `CurrentEL` and `SPSel`).
const LEVEL: u64 = 3 << 2;
const OWN_STACK: u64 = 1;
/// Where the unwind tables have the stack pointer. X0 to X30 have their own numbers.
const STACK_POINTER: TableRegister = TableRegister(31);

impl HvfCpu {
    /// Before every entry. Whoever asks from now on sends an exit after it, and that ends the next run.
    pub(crate) fn answer(&self) {
        let CpuId(cpu) = self.seat.id();
        match crate::WAY.load(std::sync::atomic::Ordering::Relaxed) {
            0 => return,
            1 => return self.vm.lookout.answer(CpuId(cpu), || self.sees()),
            _ => {}
        }
        let asked = self.vm.asked.get(cpu as usize);
        if asked.is_some_and(|asked| asked.load(SeqCst) && asked.swap(false, SeqCst)) {
            self.vm.lookout.answer(CpuId(cpu), || self.sees())
        }
    }
    /// On its own thread, while it's out of the guest.
    fn sees(&self) -> Result<Seen, CpuError> {
        self.is_at().map_err(CpuError)
    }
    fn is_at(&self) -> io::Result<Seen> {
        let flags = self.get(CPSR)?;
        if flags & LEVEL == 0 {
            return Ok(Seen::InAProgram);
        }
        let mut registers = Registers::at(KernelVa(self.get(PC)?));
        for (which, register) in (0..).map(TableRegister).zip(NUMBERED) {
            registers.set(which, self.get(register)?);
        }
        let stack = if flags & OWN_STACK == 0 || wrong!(ALookTakesTheProgramsStack) {
            SP_EL0
        } else {
            SP_EL1
        };
        registers.set(STACK_POINTER, self.get_special(stack)?);
        Ok(Seen::InTheKernel(Box::new(registers)))
    }
}
/// In the unwind tables' order, from 0 on.
const NUMBERED: [hv_reg_t; 31] = [
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15, X16, X17, X18, X19, X20,
    X21, X22, X23, X24, X25, X26, X27, X28, X29, X30,
];
