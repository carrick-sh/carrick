//! One CPU, on its thread.
use crate::{Hvf, check};
use applevisor_sys::{hv_reg_t::*, hv_sys_reg_t::*, *};
use carrick_machine::{
    BackendFault, Cpu, CpuError, CpuId, EntryState, HaltCode, HostTicks, RegisterFile, Sealed,
    Seat, Seated, Stop,
};
use carrick_wire::{
    arm64::{HVC_BELL, HVC_HALT, START_FLAGS},
    wrong,
};
use std::{
    io,
    ptr::null_mut,
    sync::{Arc, atomic::Ordering::Relaxed},
};

const _: () = assert!(size_of::<hv_exit_reason_t>() == size_of::<u32>());

pub struct HvfCpu {
    /// Keeps the VM, RAM and images alive past this CPU's drop (and past `mem::forget`).
    vm: Arc<Hvf>,
    cpu: hv_vcpu_t,
    /// Why it last stopped. The hypervisor's own memory, for as long as the CPU.
    exit: *const hv_vcpu_exit_t,
    seat: Seated,
    /// True once `Kick::listen` succeeded for this CPU, so a refused bind never unregisters an
    /// existing listener on `Drop`.
    listening: bool,
}
impl HvfCpu {
    pub(crate) fn new(vm: Arc<Hvf>, seat: Seat, entry: &EntryState) -> io::Result<HvfCpu> {
        let place = seat.id().0 as usize;
        if place >= vm.kicks.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cpu seat {place} exceeds machine size {}", vm.kicks.len()),
            ));
        }
        let (mut cpu, mut exit) = (0, null_mut::<hv_vcpu_exit_t>().cast_const());
        // SAFETY: the CPU belongs to this thread, and the seat keeps it here.
        check(unsafe { hv_vcpu_create(&mut cpu, &mut exit, null_mut()) })?;
        let seat = seat.sit();
        let mut cpu = HvfCpu {
            vm,
            cpu,
            exit,
            seat,
            listening: false,
        };
        cpu.set_registers(entry)?;
        cpu.vm.kick_of(cpu.seat.id()).listen(cpu.cpu).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "this thread already listens for another CPU",
            )
        })?;
        cpu.listening = true;
        Ok(cpu)
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "the hypervisor's own type can't hold a reason that is newer"
    )]
    fn exit_reason(&self) -> u32 {
        // SAFETY: `hv_exit_reason_t` is a 4-byte `#[repr(C)]` enum at offset 0. Reading it as a
        // raw `u32` avoids undefined behaviour if a later macOS adds a new exit reason.
        unsafe { self.exit.cast::<u32>().read() }
    }
    fn exit_exception(&self) -> hv_vcpu_exit_exception_t {
        // SAFETY: only this field is read, and it holds only `u64` fields.
        unsafe { (*self.exit).exception }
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

    /// Makes the CPU's counter 0 for the moment when the host's said `began`.
    fn begin_counter(&self, HostTicks(began): HostTicks) -> io::Result<()> {
        let mut offset = began;
        if wrong!(OnlyTheFirstMacCpuBegins) && self.seat.id() != CpuId(0) {
            offset = 0
        }
        if wrong!(ARefusingMacIsFine) {
            return Ok(());
        }
        let said = if wrong!(TheMacRefusesTheBeginning) {
            hv_error_t::HV_DENIED as hv_return_t
        } else {
            // SAFETY: this thread's own CPU, which isn't running.
            unsafe { hv_vcpu_set_vtimer_offset(self.cpu, offset) }
        };
        check(said).map_err(|why| {
            let what = format!("the hypervisor can't say when a CPU's counter begins: {why}");
            io::Error::new(why.kind(), what)
        })
    }
    /// What the kernel file asks for, then the arguments.
    fn set_registers(&self, entry: &EntryState) -> io::Result<()> {
        for wanted in &entry.registers {
            let mut all = SPECIAL.into_iter();
            let Some((_, register)) = all.find(|(_, r)| *r as u32 == wanted.register) else {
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
        // The CPU takes this from the host's counter (Arm `CNTVOFF_EL2`). All CPUs get the same, and none has run yet.
        self.begin_counter(self.vm.counter.began())?;
        self.set(CPSR, START_FLAGS)?;
        self.set(PC, entry.pc)?;
        self.set(X0, entry.record)?;
        self.set(X1, id)
    }

    /// Why the guest left, if it had a reason of its own.
    fn left(&self) -> Result<Call, String> {
        let reason = self.exit_reason();
        if reason != hv_exit_reason_t::EXCEPTION as u32 {
            return Err(format!("exit reason {reason}"));
        }
        let exception = self.exit_exception();
        let (syndrome, at) = (exception.syndrome, exception.physical_address);
        Err(match syndrome >> 26 {
            HVC => match (syndrome & 0xffff) as u16 {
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
            if self.vm.kick_of(self.seat.id()).wanted() {
                return Stop::Kicked;
            }
            // SAFETY: this thread's own CPU.
            if let Err(why) = check(unsafe { hv_vcpu_run(self.cpu) }) {
                return Stop::Broken(BackendFault(why.to_string()));
            }
            self.vm.exits.fetch_add(1, Relaxed);
            if self.exit_reason() == hv_exit_reason_t::CANCELED as u32 {
                continue; // a kick, or the rest of one that was taken before it got here
            }
            match self.left() {
                // Straight back in, after the instruction.
                Ok(Call::Ring) => self.vm.bell.ring(self.seat.id()),
                Ok(Call::Halt) => match self.get(X0) {
                    Ok(code) => return Stop::Halted(HaltCode((code & 0xffff_ffff) as u32)),
                    Err(why) => return Stop::Broken(BackendFault(why.to_string())),
                },
                Err(why) => return Stop::Broken(BackendFault(why)),
            }
        }
    }
    fn registers(&mut self) -> Result<RegisterFile, CpuError> {
        let general = (GENERAL.into_iter()).map(|(name, r)| (name, self.get(r)));
        let special = (SPECIAL.into_iter()).map(|(name, r)| (name, self.get_special(r)));
        let all = general.chain(special);
        let all = all.map(|(name, value)| Ok((name, value.map_err(CpuError)?)));
        all.collect::<Result<_, _>>().map(RegisterFile)
    }
}
impl Drop for HvfCpu {
    fn drop(&mut self) {
        if self.listening {
            self.vm.kick_of(self.seat.id()).stop_listening();
        }
        // SAFETY: this thread's own CPU, and nobody can kick it any more.
        let gone = check(unsafe { hv_vcpu_destroy(self.cpu) });
        debug_assert!(gone.is_ok(), "{gone:?}");
    }
}

/// Each with its name.
macro_rules! named {
    ($($register:ident)*) => { [$((stringify!($register), $register)),*] };
}
const GENERAL: [(&str, hv_reg_t); 33] = named! {
    X0 X1 X2 X3 X4 X5 X6 X7 X8 X9 X10 X11 X12 X13 X14 X15 X16 X17 X18 X19 X20 X21 X22 X23 X24 X25 X26 X27 X28
    X29 X30 PC CPSR
};
/// What a kernel file may set, and what a crash report shows. Their numbers are the architecture's.
const SPECIAL: [(&str, hv_sys_reg_t); 14] = named! {
    SCTLR_EL1 TCR_EL1 MAIR_EL1 TTBR0_EL1 TTBR1_EL1 VBAR_EL1 TPIDR_EL1 SP_EL0 SP_EL1 ELR_EL1 SPSR_EL1 ESR_EL1
    FAR_EL1 CNTV_CVAL_EL0
};

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_machine::{Backend, Bell, CpuCount, RAM_BASE, Roster, VmConfig};
    use carrick_wire::bytes_of;

    struct Silent;
    impl Bell for Silent {
        fn ring(&self, _: CpuId) {}
    }

    /// macOS lets a process have one machine at a time, and unit tests run in parallel.
    fn alone() -> std::sync::MutexGuard<'static, ()> {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        ONE.lock().unwrap_or_else(|failed| failed.into_inner())
    }

    fn write_code(ram: &carrick_machine::GuestRam, code: &[u8]) {
        unsafe extern "C" {
            fn sys_icache_invalidate(start: *mut libc::c_void, len: usize);
        }
        ram.bytes(RAM_BASE, code.len() as u64)
            .unwrap()
            .copy_from(code);
        ram.wrote(RAM_BASE, code.len() as u64);
        let (host, _) = ram.mapping();
        // SAFETY: we just wrote `code.len()` bytes at the start of RAM.
        unsafe { sys_icache_invalidate(host.as_ptr().cast(), code.len()) };
    }

    /// Without `stop_listening` in `HvfCpu::drop`, kicking a dropped CPU calls `hv_vcpus_exit` on a
    /// handle that HVF may have handed to another CPU (on M4, `hv_vcpu_create` reuses 0, and
    /// `hv_vcpus_exit` on a destroyed CPU returns `HV_SUCCESS`).
    #[test]
    fn kick_to_a_dropped_cpu_does_not_hit_a_reused_handle() {
        let _alone = alone();
        let cpus = CpuCount::new(2).unwrap();
        let cfg = VmConfig { cpus, ram: 4 << 20 };
        let (hvf, _) = Hvf::create(&cfg, (), Arc::new(Silent)).unwrap();
        let hvf = Arc::new(hvf);
        // `hvc #1`: with no stray kick, `hv_vcpu_run` returns `EXCEPTION`; a kick that reached
        // `cpu1` returns `CANCELED`.
        write_code(hvf.ram(), bytes_of(&0xd400_0022u32));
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
        let reason = cpu1.exit_reason();
        assert_eq!(
            reason,
            hv_exit_reason_t::EXCEPTION as u32,
            "kicking dropped cpu 0 (id {id0}) hit cpu 1 (id {id1})"
        );
    }

    /// The kick loop relies on `hv_vcpus_exit` being kept when the CPU is not inside
    /// `hv_vcpu_run`. Apple's page does not document that, so check it directly: before the first
    /// run, 100,000 times between runs, and with three merged exits.
    #[test]
    fn exit_before_and_between_runs_is_kept() {
        let _alone = alone();
        let cpus = CpuCount::new(1).unwrap();
        let cfg = VmConfig { cpus, ram: 4 << 20 };
        let (hvf, _) = Hvf::create(&cfg, (), Arc::new(Silent)).unwrap();
        let hvf = Arc::new(hvf);
        // `add x2, x2, #1; str x2, [x0]; hvc #1; b .-12`
        let code = [0x9100_0442u32, 0xf900_0002, 0xd400_0022, 0x17ff_fffd];
        write_code(hvf.ram(), bytes_of(&code));
        let data = carrick_machine::Gpa(RAM_BASE.0 + 0x1000);
        let entry = EntryState {
            pc: RAM_BASE.0,
            record: data.0,
            registers: vec![],
        };
        let (_, mut seats) = Roster::new(cpus);
        let cpu = hvf.bind(seats.remove(0), &entry).unwrap();
        let count = || -> u64 { hvf.ram().bytes(data, 8).unwrap().read(0).unwrap() };
        let exit = || {
            // SAFETY: `cpu` is alive on this thread.
            check(unsafe { hv_vcpus_exit(&cpu.cpu, 1) }).unwrap();
        };
        let run = || {
            // SAFETY: `cpu` belongs to this thread and is not running.
            check(unsafe { hv_vcpu_run(cpu.cpu) }).unwrap();
            cpu.exit_reason()
        };

        // Before the first run: canceled with 0 instructions executed, then runs once.
        exit();
        assert_eq!(run(), hv_exit_reason_t::CANCELED as u32);
        assert_eq!(count(), 0);
        assert_eq!(run(), hv_exit_reason_t::EXCEPTION as u32);
        assert_eq!(count(), 1);

        // Between runs: kept every time without executing an instruction.
        for round in 0..100_000 {
            exit();
            assert_eq!(run(), hv_exit_reason_t::CANCELED as u32, "round {round}");
            assert_eq!(count(), 1, "an instruction ran on round {round}");
        }

        // Three exits merge into one cancel, then normal execution resumes.
        exit();
        exit();
        exit();
        assert_eq!(run(), hv_exit_reason_t::CANCELED as u32);
        assert_eq!(count(), 1);
        assert_eq!(run(), hv_exit_reason_t::EXCEPTION as u32);
        assert_eq!(count(), 2);
        assert_eq!(run(), hv_exit_reason_t::EXCEPTION as u32);
        assert_eq!(count(), 3);
    }

    /// The hypervisor looks at X0 before we do. A number for a service of the CPU (Arm DEN 0028) never gets out to us, and the
    /// guest goes on behind its `HVC`. That's why a bell says [`BELL_X0`](carrick_wire::arm64::BELL_X0). If the second half
    /// fails, macOS has changed, and only the reason is gone.
    #[test]
    fn a_bell_gets_out_whatever_the_hypervisor_keeps() {
        let _alone = alone();
        let first_out = |x0| {
            let cpus = CpuCount::new(1).unwrap();
            let cfg = VmConfig { cpus, ram: 4 << 20 };
            let (hvf, _) = Hvf::create(&cfg, (), Arc::new(Silent)).unwrap();
            let hvf = Arc::new(hvf);
            // `hvc #0; hvc #1`
            write_code(hvf.ram(), bytes_of(&[0xd400_0002u32, 0xd400_0022]));
            let entry = EntryState {
                pc: RAM_BASE.0,
                record: x0,
                registers: vec![],
            };
            let (_, mut seats) = Roster::new(cpus);
            let cpu = hvf.bind(seats.remove(0), &entry).unwrap();
            // SAFETY: `cpu` belongs to this thread and is not running.
            check(unsafe { hv_vcpu_run(cpu.cpu) }).unwrap();
            cpu.left()
        };
        let bell = first_out(carrick_wire::arm64::BELL_X0);
        assert!(matches!(bell, Ok(Call::Ring)), "nobody hears a bell");
        let kept = first_out(0xc18c_66cf);
        assert!(matches!(kept, Ok(Call::Halt)), "it has kept nothing");
    }

    /// A refused duplicate bind on the same seat must not unregister the live CPU's kick handle.
    #[test]
    fn failed_second_bind_keeps_first_listener() {
        let _alone = alone();
        let cpus = CpuCount::new(2).unwrap();
        let cfg = VmConfig { cpus, ram: 4 << 20 };
        let (hvf, _) = Hvf::create(&cfg, (), Arc::new(Silent)).unwrap();
        let hvf = Arc::new(hvf);
        // `hvc #1`
        write_code(hvf.ram(), bytes_of(&0xd400_0022u32));
        let entry = EntryState {
            pc: RAM_BASE.0,
            record: 0,
            registers: vec![],
        };
        let (_, mut seats) = Roster::new(cpus);
        let (_, mut dup_seats) = Roster::new(CpuCount::new(1).unwrap());
        let cpu0 = hvf.bind(seats.remove(0), &entry).unwrap();
        // Both another seat and a duplicate of seat 0 fail on the same thread (either from
        // `hv_vcpu_create` returning `HV_BUSY` or from `Kick::listen` returning `AlreadyExists`).
        assert!(hvf.bind(seats.remove(0), &entry).is_err());
        assert!(hvf.bind(dup_seats.remove(0), &entry).is_err());
        // `cpu0` must still be registered for `hv_vcpus_exit`.
        hvf.kick(CpuId(0));
        // SAFETY: `cpu0` belongs to this thread and is not running.
        check(unsafe { hv_vcpu_run(cpu0.cpu) }).unwrap();
        assert_eq!(
            cpu0.exit_reason(),
            hv_exit_reason_t::CANCELED as u32,
            "failed duplicate bind unregistered cpu 0's kick listener"
        );
    }

    /// For measuring only, and never to land: what a cancelled CPU looks like when it slept, and when it worked.
    #[test]
    fn experiment_where_a_cancelled_cpu_is() {
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        use std::time::{Duration, Instant};
        let _alone = alone();
        // `wfi; add x2, x2, #1; b .-8`, then `add x2, x2, #1; b .-4`, both with interrupts masked and none coming.
        let sleeps = [0xd503_207fu32, 0x9100_0442, 0x17ff_fffe];
        let works = [0x9100_0442u32, 0x17ff_ffff, 0];
        for (what, code) in [("sleeps", sleeps), ("works", works)] {
            let cpus = CpuCount::new(1).unwrap();
            let cfg = VmConfig { cpus, ram: 4 << 20 };
            let (hvf, _) = Hvf::create(&cfg, (), Arc::new(Silent)).unwrap();
            let hvf = Arc::new(hvf);
            write_code(hvf.ram(), bytes_of(&code));
            let entry = EntryState {
                pc: RAM_BASE.0,
                record: 0,
                registers: vec![],
            };
            let (_, mut seats) = Roster::new(cpus);
            let cpu = hvf.bind(seats.remove(0), &entry).unwrap();
            let handle = cpu.cpu;
            // SAFETY: this thread's own name.
            let port = unsafe { libc::pthread_mach_thread_np(libc::pthread_self()) };
            let (asked, answered) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
            let (asked2, answered2) = (asked.clone(), answered.clone());
            const ROUNDS: u64 = 2000;
            let looker = std::thread::spawn(move || {
                let mut states = std::collections::BTreeMap::new();
                let mut late = Vec::new();
                for round in 1..=ROUNDS {
                    std::thread::sleep(Duration::from_micros(200 + round % 7 * 100));
                    // SAFETY: an empty record of numbers.
                    let mut info: libc::thread_basic_info = unsafe { std::mem::zeroed() };
                    let mut count = (size_of_val(&info) / 4) as u32;
                    // SAFETY: `info` has as many words as `count` says.
                    let said = unsafe {
                        libc::thread_info(
                            port,
                            libc::THREAD_BASIC_INFO as u32,
                            (&raw mut info).cast(),
                            &mut count,
                        )
                    };
                    *states.entry((said, info.run_state)).or_insert(0) += 1;
                    asked2.store(round, SeqCst);
                    let start = Instant::now();
                    // SAFETY: the CPU outlives this thread.
                    check(unsafe { hv_vcpus_exit(&handle, 1) }).unwrap();
                    let sent = start.elapsed();
                    while answered2.load(SeqCst) < round {
                        std::hint::spin_loop();
                    }
                    late.push((start.elapsed(), sent));
                }
                late.sort();
                let nth = |n: usize| late[(late.len() - 1) * n / 100];
                println!(
                    "  thread states {states:?}; answered after (all, call) median {:?}, 99 % {:?}, most {:?}",
                    nth(50),
                    nth(99),
                    nth(100)
                );
            });
            let mut places = std::collections::BTreeMap::new();
            let (mut reading, mut extra, mut last_exec) = (Duration::ZERO, 0, 0);
            let (mut turned, mut count) = (0u64, 0);
            let begin = Instant::now();
            while answered.load(SeqCst) < ROUNDS {
                // SAFETY: this thread's own CPU.
                check(unsafe { hv_vcpu_run(handle) }).unwrap();
                assert_eq!(cpu.exit_reason(), hv_exit_reason_t::CANCELED as u32);
                let round = asked.load(SeqCst);
                if round == answered.load(SeqCst) {
                    extra += 1;
                    continue;
                }
                let start = Instant::now();
                let pc = cpu.get(PC).unwrap();
                for register in [X30, X29, CPSR] {
                    std::hint::black_box(cpu.get(register).unwrap());
                }
                for register in [SP_EL0, SP_EL1, TTBR0_EL1, TTBR1_EL1, TCR_EL1] {
                    std::hint::black_box(cpu.get_special(register).unwrap());
                }
                reading += start.elapsed();
                let now = cpu.get(X2).unwrap();
                turned += u64::from(now != count);
                count = now;
                *places.entry(pc - RAM_BASE.0).or_insert(0) += 1;
                // SAFETY: this thread's own CPU, and it writes one number.
                check(unsafe { hv_vcpu_get_exec_time(handle, &mut last_exec) }).unwrap();
                answered.store(round, SeqCst);
            }
            println!(
                "{what}: places {places:x?}, it had gone on in {turned} of {ROUNDS} (x2 = {count}), stray cancels {extra}, nine registers take {:?}, it ran {:?} of {:?}",
                reading / ROUNDS as u32,
                Duration::from_nanos(last_exec),
                begin.elapsed()
            );
            looker.join().unwrap();
        }
    }
}
