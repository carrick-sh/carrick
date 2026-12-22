//! One CPU, on its thread.
use crate::{Hvf, check};
use applevisor_sys::{hv_reg_t::*, hv_sys_reg_t::*, *};
use carrick_machine::{
    BackendFault, Cpu, CpuError, EntryState, HaltCode, RegisterFile, RegisterValue, Sealed, Seat,
    Seated, Stop,
};
use carrick_wire::arm64::{
    FLAGS, HVC_BELL, HVC_HALT, PC as PC_NUMBER, START_FLAGS, X0 as X0_NUMBER,
};
use std::{
    io,
    ptr::null_mut,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
};

pub struct HvfCpu {
    /// Keeps the VM, RAM and images alive past this CPU's drop (and past `mem::forget`).
    vm: Arc<Hvf>,
    cpu: hv_vcpu_t,
    /// Why it last stopped. The hypervisor's own memory, for as long as the CPU.
    exit: *const hv_vcpu_exit_t,
    seat: Seated,
}
impl HvfCpu {
    pub(crate) fn new(vm: Arc<Hvf>, seat: Seat, entry: &EntryState) -> io::Result<HvfCpu> {
        let (mut cpu, mut exit) = (0, null_mut::<hv_vcpu_exit_t>().cast_const());
        // SAFETY: the CPU belongs to this thread, and the seat keeps it here.
        check(unsafe { hv_vcpu_create(&mut cpu, &mut exit, null_mut()) })?;
        let seat = seat.sit();
        let cpu = HvfCpu {
            vm,
            cpu,
            exit,
            seat,
        };
        cpu.set_registers(entry)?;
        cpu.vm.kicks[cpu.place()].listen(Some(cpu.cpu));
        Ok(cpu)
    }
    fn place(&self) -> usize {
        self.seat.id().0 as usize
    }
    fn get(&self, register: hv_reg_t) -> io::Result<u64> {
        let mut value = 0;
        // SAFETY: this thread's own CPU, which isn't running.
        check(unsafe { hv_vcpu_get_reg(self.cpu, register, &mut value) })?;
        Ok(value)
    }
    fn set(&self, register: hv_reg_t, value: u64) -> io::Result<()> {
        // SAFETY: as above.
        check(unsafe { hv_vcpu_set_reg(self.cpu, register, value) })
    }
    fn get_special(&self, register: hv_sys_reg_t) -> io::Result<u64> {
        let mut value = 0;
        // SAFETY: as above.
        check(unsafe { hv_vcpu_get_sys_reg(self.cpu, register, &mut value) })?;
        Ok(value)
    }
    fn set_special(&self, register: hv_sys_reg_t, value: u64) -> io::Result<()> {
        // SAFETY: as above.
        check(unsafe { hv_vcpu_set_sys_reg(self.cpu, register, value) })
    }

    /// What the kernel file asks for, then the arguments.
    fn set_registers(&self, entry: &EntryState) -> io::Result<()> {
        for wanted in &entry.registers {
            let mut all = SPECIAL.into_iter();
            let Some(register) = all.find(|r| *r as u32 == wanted.register) else {
                let what = format!("the kernel file sets register {:#x}", wanted.register);
                return Err(io::Error::new(io::ErrorKind::InvalidInput, what));
            };
            self.set_special(register, wanted.value)?;
        }
        let id = u64::from(self.seat.id().0);
        // Its address in the interrupt controller. One message there reaches 16 CPUs, so each 16
        // share the second level.
        const ALWAYS_SET: u64 = 1 << 31;
        self.set_special(MPIDR_EL1, ALWAYS_SET | (id / 16) << 8 | (id % 16))?;
        // SAFETY: as above. The guest's counter is the host's, so all CPUs agree and so does this
        // process.
        check(unsafe { hv_vcpu_set_vtimer_offset(self.cpu, 0) })?;
        self.set(CPSR, START_FLAGS)?;
        self.set(PC, entry.pc)?;
        self.set(X0, entry.record)?;
        self.set(X1, id)
    }

    /// Why the guest left, if it had a reason of its own.
    fn left(&self) -> Result<Call, String> {
        // SAFETY: the hypervisor fills it before each return, and only this thread runs the CPU.
        let hv_vcpu_exit_t { reason, exception } = unsafe { *self.exit };
        if reason != hv_exit_reason_t::EXCEPTION {
            return Err(format!("{reason:?}"));
        }
        let (syndrome, at) = (exception.syndrome, exception.physical_address);
        Err(match syndrome >> 26 {
            HVC => match syndrome as u16 {
                HVC_BELL => return Ok(Call::Ring),
                HVC_HALT => return Ok(Call::Halt),
                other => format!("the guest called with {other:#x}"),
            },
            // A write to an image ends here too.
            DATA if syndrome & WRITE != 0 => {
                format!("the guest wrote to {at:#x}, which isn't RAM")
            }
            DATA => format!("the guest read {at:#x}, where there is nothing"),
            CODE => format!("the guest ran {at:#x}, where there is nothing"),
            _ => format!("{exception:x?}"),
        })
    }
}
enum Call {
    Ring,
    Halt,
}
// What the top six bits of the syndrome say, and one bit of a refused access.
const HVC: u64 = 0x16;
const CODE: u64 = 0x20;
const DATA: u64 = 0x24;
const WRITE: u64 = 1 << 6;

impl Cpu for HvfCpu {
    fn seat(&self) -> &Seated {
        &self.seat
    }
    fn run(&mut self, _: &Sealed) -> Stop {
        loop {
            if self.vm.kicks[self.place()].taken() {
                return Stop::Kicked;
            }
            // SAFETY: this thread's own CPU.
            if let Err(why) = check(unsafe { hv_vcpu_run(self.cpu) }) {
                return Stop::Broken(BackendFault(why.to_string()));
            }
            // SAFETY: as in `left`.
            if unsafe { (*self.exit).reason } == hv_exit_reason_t::CANCELED {
                continue; // a kick, or the rest of one that was taken before it got here
            }
            match self.left() {
                // Straight back in, after the instruction.
                Ok(Call::Ring) => self.vm.bell.ring(self.seat.id()),
                Ok(Call::Halt) => match self.get(X0) {
                    Ok(code) => return Stop::Halted(HaltCode(code as u32)),
                    Err(why) => return Stop::Broken(BackendFault(why.to_string())),
                },
                Err(why) => return Stop::Broken(BackendFault(why)),
            }
        }
    }
    fn registers(&mut self) -> Result<RegisterFile, CpuError> {
        let general = GENERAL.into_iter().zip(X0_NUMBER..);
        let general = general.map(|(r, number)| (number, self.get(r)));
        let special = (SPECIAL.into_iter()).map(|r| (r as u32, self.get_special(r)));
        let all = general.chain(special).map(|(register, value)| {
            Ok(RegisterValue {
                register,
                _pad: 0,
                value: value.map_err(CpuError)?,
            })
        });
        Ok(RegisterFile(all.collect::<Result<_, _>>()?))
    }
}
impl Drop for HvfCpu {
    fn drop(&mut self) {
        self.vm.kicks[self.place()].listen(None);
        // SAFETY: this thread's own CPU, and nobody can kick it any more.
        let gone = check(unsafe { hv_vcpu_destroy(self.cpu) });
        debug_assert!(gone.is_ok(), "{gone:?}");
    }
}

/// How other threads get a CPU out of the guest.
#[derive(Default)]
pub(crate) struct Kick {
    wanted: AtomicBool,
    /// While it exists. The lock keeps it from going away under a kick.
    cpu: Mutex<Option<hv_vcpu_t>>,
}
impl Kick {
    pub(crate) fn send(&self) {
        self.wanted.store(true, SeqCst);
        let guard = self.cpu.lock().expect("a hypervisor call doesn't panic");
        if let Some(cpu) = *guard {
            // SAFETY: holding `guard` keeps `Drop` from calling `hv_vcpu_destroy` while
            // `hv_vcpus_exit` runs. If the CPU isn't in the guest, its next `hv_vcpu_run` returns
            // at once. Release the lock before asserting so a failure never poisons it.
            let sent = unsafe { hv_vcpus_exit(&cpu, 1) };
            drop(guard);
            let sent = check(sent);
            debug_assert!(sent.is_ok(), "{sent:?}");
        }
    }
    fn listen(&self, cpu: Option<hv_vcpu_t>) {
        *self.cpu.lock().expect("as above") = cpu;
    }
    fn taken(&self) -> bool {
        self.wanted.swap(false, SeqCst)
    }
}

/// In the order of their numbers in `carrick_wire::arm64`.
const GENERAL: [hv_reg_t; 33] = [
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15, X16, X17, X18, X19, X20,
    X21, X22, X23, X24, X25, X26, X27, X28, X29, X30, PC, CPSR,
];
const _: () = assert!(PC_NUMBER == X0_NUMBER + 31 && FLAGS == X0_NUMBER + 32);
/// What a kernel file may set, and what a crash report shows. Their numbers are the architecture's.
const SPECIAL: [hv_sys_reg_t; 14] = [
    SCTLR_EL1,
    TCR_EL1,
    MAIR_EL1,
    TTBR0_EL1,
    TTBR1_EL1,
    VBAR_EL1,
    TPIDR_EL1,
    SP_EL0,
    SP_EL1,
    ELR_EL1,
    SPSR_EL1,
    ESR_EL1,
    FAR_EL1,
    CNTV_CVAL_EL0,
];

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_machine::{Backend, Bell, CpuCount, CpuId, RAM_BASE, Roster, VmConfig};

    struct Silent;
    impl Bell for Silent {
        fn ring(&self, _: CpuId) {}
    }

    /// Without `listen(None)` in `HvfCpu::drop`, kicking a dropped CPU calls `hv_vcpus_exit` on a
    /// handle that HVF may have handed to another CPU (on M4, `hv_vcpu_create` reuses 0, and
    /// `hv_vcpus_exit` on a destroyed CPU returns `HV_SUCCESS`).
    #[test]
    fn kick_to_a_dropped_cpu_does_not_hit_a_reused_handle() {
        unsafe extern "C" {
            fn sys_icache_invalidate(start: *mut libc::c_void, len: usize);
        }
        let cpus = CpuCount::new(2).unwrap();
        let cfg = VmConfig { cpus, ram: 4 << 20 };
        let (hvf, _) = Hvf::create(&cfg, (), Arc::new(Silent)).unwrap();
        let hvf = Arc::new(hvf);
        // `hvc #1`: with no stray kick, `hv_vcpu_run` returns `EXCEPTION`; a kick that reached
        // `cpu1` returns `CANCELED`.
        hvf.ram()
            .bytes(RAM_BASE, 4)
            .unwrap()
            .copy_from(&0xd400_0022u32.to_le_bytes());
        let (host, _) = hvf.ram().mapping();
        // SAFETY: we just wrote these 4 bytes at the start of RAM.
        unsafe { sys_icache_invalidate(host.as_ptr().cast(), 4) };
        let entry = EntryState {
            pc: RAM_BASE.0,
            record: 0,
            registers: vec![],
        };
        let (_, mut seats) = Roster::new(cpus);
        let seat0 = seats.remove(0);
        let seat1 = seats.remove(0);
        let cpu0 = hvf.bind(seat0, &entry).unwrap();
        let id0 = cpu0.cpu;
        drop(cpu0);
        let cpu1 = hvf.bind(seat1, &entry).unwrap();
        let id1 = cpu1.cpu;
        hvf.kick(CpuId(0));
        // SAFETY: `cpu1` belongs to this thread and is not running.
        check(unsafe { hv_vcpu_run(cpu1.cpu) }).unwrap();
        // SAFETY: filled by `hv_vcpu_run` above.
        let reason = unsafe { (*cpu1.exit).reason };
        assert_eq!(
            reason,
            hv_exit_reason_t::EXCEPTION,
            "kicking dropped cpu 0 (id {id0}) hit cpu 1 (id {id1})"
        );
    }
}
