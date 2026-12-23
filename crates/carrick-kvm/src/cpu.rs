//! One CPU, on its thread.
use crate::{Kvm, ioctl, request};
use carrick_machine::{
    BackendFault, Cpu, CpuError, CpuId, EntryState, HaltCode, RegisterFile, RegisterValue, Sealed,
    Seat, Seated, Stop,
};
use carrick_wire::{
    Cursor,
    x86::{DOORBELL_PORT, HALT_PORT, START_CODE, START_DATA, register},
};
use kvm_bindings::{
    KVM_CAP_ENFORCE_PV_FEATURE_CPUID, KVM_MP_STATE_RUNNABLE, KVM_VCPU_TSC_CTRL,
    KVM_VCPU_TSC_OFFSET, kvm_device_attr, kvm_enable_cap, kvm_mp_state, kvm_regs, kvm_segment,
    kvm_sregs,
};
use kvm_ioctls::{VcpuExit, VcpuFd};
use std::{io, sync::Arc};

pub struct KvmCpu {
    // Drop `cpu` before `vm` so the vCPU descriptor closes before `GuestRam` can be unmapped.
    cpu: VcpuFd,
    vm: Arc<Kvm>,
    /// Which signals this thread blocked before it had a CPU.
    before: libc::sigset_t,
    seat: Seated,
}
impl KvmCpu {
    /// KVM can't destroy a CPU, so each seat has at most one for as long as the machine.
    pub(crate) fn new(vm: Arc<Kvm>, seat: Seat, entry: &EntryState) -> io::Result<KvmCpu> {
        let id = seat.id();
        let kick = vm
            .kicks
            .get(id.0 as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "CPU id out of range"))?;
        let cpu = vm.vm.create_vcpu(id.0.into())?;
        if vm
            .vm
            .check_extension_raw(KVM_CAP_ENFORCE_PV_FEATURE_CPUID.into())
            > 0
        {
            let enforce = kvm_enable_cap {
                cap: KVM_CAP_ENFORCE_PV_FEATURE_CPUID,
                args: [1, 0, 0, 0],
                ..Default::default()
            };
            cpu.enable_cap(&enforce)?;
        }
        cpu.set_cpuid2(&vm.leaves(id))?;
        set_registers(&cpu, id, entry)?;
        // The guest's counter is the host's, so all CPUs agree and so does this process.
        let zero = 0u64;
        let offset = kvm_device_attr {
            group: KVM_VCPU_TSC_CTRL,
            attr: KVM_VCPU_TSC_OFFSET.into(),
            addr: &raw const zero as u64,
            flags: 0,
        };
        // SAFETY: KVM reads both during the call.
        unsafe { ioctl(&cpu, request::SET_DEVICE_ATTR, &raw const offset) }?;
        // Every CPU starts at the entry. None waits for another to start it.
        cpu.set_mp_state(kvm_mp_state {
            mp_state: KVM_MP_STATE_RUNNABLE,
        })?;
        let before = kick.listen(&cpu)?;
        Ok(KvmCpu {
            cpu,
            vm,
            before,
            seat: seat.sit(),
        })
    }
}
impl Cpu for KvmCpu {
    fn seat(&self) -> &Seated {
        &self.seat
    }
    fn run(&mut self, _: &Sealed) -> Stop {
        let id = self.seat.id();
        let kick = self.vm.kick_of(id);
        if kick.wanted() {
            return Stop::Kicked;
        }
        let mut refused = 0u32;
        loop {
            let why = match self.cpu.run() {
                // Straight back in. KVM finishes the instruction only there, and a kick gets out
                // all the same, because its signal is still waiting.
                Ok(VcpuExit::IoOut(DOORBELL_PORT, _)) => {
                    if refused > 0 {
                        eprintln!("WENT ON after {refused} refusals, guest cpu {}", id.0);
                        refused = 0;
                    }
                    self.vm.bell.ring(id);
                    continue;
                }
                Ok(VcpuExit::IoOut(HALT_PORT, code @ [_, _, _, _])) => {
                    let code = Cursor::new(code).take().expect("four bytes");
                    return Stop::Halted(HaltCode(code));
                }
                // A write to an image ends here too. KVM would skip it and go on.
                Ok(VcpuExit::MmioWrite(at, bytes)) => {
                    format!("the guest wrote {bytes:x?} to {at:#x}, which isn't RAM")
                }
                Ok(VcpuExit::MmioRead(at, _)) => {
                    format!("the guest read {at:#x}, where there is nothing")
                }
                Ok(VcpuExit::FailEntry(7, cpu)) => {
                    refused += 1;
                    eprintln!("REFUSED guest cpu {} host cpu {cpu} time {refused} in a row", id.0);
                    if refused < 200 {
                        continue;
                    }
                    format!("refused {refused} times")
                }
                Ok(VcpuExit::FailEntry(reason, cpu)) => format_fail_entry(reason, cpu),
                Ok(other) => format!("{other:?}"),
                Err(why) if why.errno() == libc::EINTR => {
                    kick.take_signal();
                    if kick.wanted() {
                        return Stop::Kicked;
                    }
                    // Another signal, or a debugger. It has had its turn.
                    continue;
                }
                Err(why) => format!("KVM_RUN: {why}"),
            };
            return Stop::Broken(BackendFault(why));
        }
    }
    fn registers(&mut self) -> Result<RegisterFile, CpuError> {
        let read = || -> io::Result<_> { Ok((self.cpu.get_regs()?, self.cpu.get_sregs()?)) };
        let (mut general, mut special) = read().map_err(CpuError)?;
        let all = numbered(&mut general, &mut special).map(|(register, value)| RegisterValue {
            register,
            _pad: 0,
            value: *value,
        });
        Ok(RegisterFile(all.into()))
    }
}
impl Drop for KvmCpu {
    fn drop(&mut self) {
        self.vm.kick_of(self.seat.id()).stop_listening(&self.before);
    }
}

/// Every register that has a number here, and where KVM keeps it.
fn numbered<'a>(r: &'a mut kvm_regs, s: &'a mut kvm_sregs) -> [(u32, &'a mut u64); 25] {
    [
        (register::RAX, &mut r.rax),
        (register::RCX, &mut r.rcx),
        (register::RDX, &mut r.rdx),
        (register::RBX, &mut r.rbx),
        (register::RSP, &mut r.rsp),
        (register::RBP, &mut r.rbp),
        (register::RSI, &mut r.rsi),
        (register::RDI, &mut r.rdi),
        (register::R8, &mut r.r8),
        (register::R9, &mut r.r9),
        (register::R10, &mut r.r10),
        (register::R11, &mut r.r11),
        (register::R12, &mut r.r12),
        (register::R13, &mut r.r13),
        (register::R14, &mut r.r14),
        (register::R15, &mut r.r15),
        (register::RIP, &mut r.rip),
        (register::RFLAGS, &mut r.rflags),
        (register::CR0, &mut s.cr0),
        (register::CR2, &mut s.cr2),
        (register::CR3, &mut s.cr3),
        (register::CR4, &mut s.cr4),
        (register::EFER, &mut s.efer),
        (register::FS_BASE, &mut s.fs.base),
        (register::GS_BASE, &mut s.gs.base),
    ]
}
/// 64-bit mode with flat segments, then what the kernel file asks for, then the arguments.
fn set_registers(cpu: &VcpuFd, id: CpuId, entry: &EntryState) -> io::Result<()> {
    const ALWAYS_SET: u64 = 2;
    let mut general = kvm_regs {
        rflags: ALWAYS_SET,
        ..Default::default()
    };
    let mut special = cpu.get_sregs()?;
    let flat = |selector, type_, long| kvm_segment {
        limit: u32::MAX,
        selector,
        type_,
        present: 1,
        s: 1,
        l: long,
        db: 1 - long,
        g: 1,
        ..Default::default()
    };
    const RUN_AND_READ: u8 = 11;
    const READ_AND_WRITE: u8 = 3;
    special.cs = flat(START_CODE, RUN_AND_READ, 1);
    let data = flat(START_DATA, READ_AND_WRITE, 0);
    (special.ds, special.es, special.ss) = (data, data, data);
    (special.fs, special.gs) = (data, data);
    for wanted in &entry.registers {
        let mut all = numbered(&mut general, &mut special).into_iter();
        let Some((_, value)) = all.find(|(register, _)| *register == wanted.register) else {
            let what = format!("the kernel file sets register {:#x}", wanted.register);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, what));
        };
        *value = wanted.value;
    }
    general.rip = entry.pc;
    (general.rdi, general.rsi) = (entry.record, id.0.into());
    cpu.set_sregs(&special)?;
    Ok(cpu.set_regs(&general)?)
}

/// Explains `KVM_EXIT_FAIL_ENTRY` using Intel SDM Vol. 3C VM-instruction error numbers and
/// VM-entry failure basic exit reasons (bit 31 set: 33, 34, 41).
///
/// The CPU number reported by `KVM_EXIT_FAIL_ENTRY` is the host CPU (`fail_entry.cpu`), not the
/// guest vCPU index.
fn format_fail_entry(reason: u64, host_cpu: u32) -> String {
    let text = match reason {
        4 => Some("VMLAUNCH with non-clear VMCS"),
        5 => Some("VMRESUME with non-launched VMCS"),
        7 => Some("VM entry with invalid control field(s)"),
        8 => Some("VM entry with invalid host-state field(s)"),
        0x8000_0021 => Some("VM-entry failure due to invalid guest state"),
        0x8000_0022 => Some("VM-entry failure due to MSR loading"),
        0x8000_0029 => Some("VM-entry failure due to machine-check event"),
        _ => None,
    };
    match text {
        Some(text) => {
            format!(
                "KVM failed to enter the guest on host CPU {host_cpu}: {text} (reason {reason:#x})"
            )
        }
        None => {
            format!("KVM failed to enter the guest on host CPU {host_cpu} (reason {reason:#x})")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::format_fail_entry;

    #[test]
    fn fail_entry_is_explained_with_cpu_number() {
        assert_eq!(
            format_fail_entry(7, 2),
            "KVM failed to enter the guest on host CPU 2: VM entry with invalid control field(s) (reason 0x7)"
        );
        assert_eq!(
            format_fail_entry(8, 1),
            "KVM failed to enter the guest on host CPU 1: VM entry with invalid host-state field(s) (reason 0x8)"
        );
        assert_eq!(
            format_fail_entry(0x8000_0021, 3),
            "KVM failed to enter the guest on host CPU 3: VM-entry failure due to invalid guest state (reason 0x80000021)"
        );
        assert_eq!(
            format_fail_entry(0x8000_0022, 0),
            "KVM failed to enter the guest on host CPU 0: VM-entry failure due to MSR loading (reason 0x80000022)"
        );
        assert_eq!(
            format_fail_entry(0x8000_0029, 0),
            "KVM failed to enter the guest on host CPU 0: VM-entry failure due to machine-check event (reason 0x80000029)"
        );
        assert_eq!(
            format_fail_entry(0x1234, 5),
            "KVM failed to enter the guest on host CPU 5 (reason 0x1234)"
        );
    }
}
