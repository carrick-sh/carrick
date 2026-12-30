//! What an adapter for arm64 has to do. The guest is a few instructions for each test, and
//! writes its numbers out, so it also checks the ones in `carrick_wire::arm64`.
//!
//! `carrick-hvf` runs them against a Mac's hypervisor, and `carrick-soft-arm64` against its own CPU on Linux. So both show a
//! kernel the same machine.
use carrick_elf::{
    Address, FileHeader, FileKind, FileOffset, Ident, Segment, SegmentFlags, SegmentKind,
};
#[cfg(target_os = "macos")]
use carrick_hvf::Hvf as Vm;
use carrick_machine::*;
#[cfg(target_os = "linux")]
use carrick_soft_arm64::Soft as Vm;
use carrick_wire::{
    Cursor, ElfNote, KernelNote, PROTOCOL, PersonalityName, REACH, arm64, bytes_of,
};
use std::{
    arch::global_asm,
    fs::File,
    io::Write,
    ops::RangeInclusive,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst},
        mpsc::{RecvTimeoutError, channel},
    },
    thread::{self, ThreadId},
    time::{Duration, Instant, SystemTime},
};

/// Only a Mac's hypervisor is asked where a CPU is as yet.
#[cfg(target_os = "macos")]
mod look;

const BLOCK: u64 = 2 << 20;
/// With room for what the loader puts behind a kernel.
const RAM: u64 = 8 * BLOCK;
/// Nothing here takes this long unless it is stuck.
const STUCK: Duration = Duration::from_secs(20);

// Every program starts with X0 at the data page and X1 as its CPU's number. The first words say
// where each begins, because Apple's linker may move whatever has a name of its own.
global_asm!(
    ".balign 4096",
    ".globl _guest",
    "_guest:",
    ".quad Lhalt - _guest, Lspin - _guest, Lring - _guest, Lidle - _guest",
    ".quad Limage - _guest, Lclock - _guest, Limage_wait - _guest, Lfill - _guest",
    ".quad Lturns - _guest",
    // The only exception that anyone expects is an interrupt.
    ".balign 2048",
    "Lvectors:",
    ".rept 5",
    ".balign 128",
    "hvc #0x99",
    ".endr",
    ".balign 128",
    "b Lon_host",
    ".rept 10",
    ".balign 128",
    "hvc #0x99",
    ".endr",
    ".balign 128",
    //
    "Lhalt:",
    "mov x3, #3",
    "2: hvc #0",
    "subs x3, x3, #1",
    "b.ne 2b",
    "movz x19, #0x7788",
    "movk x19, #0x5566, lsl #16",
    "movk x19, #0x3344, lsl #32",
    "movk x19, #0x1122, lsl #48",
    "movz w0, #0x0304",
    "movk w0, #0x0102, lsl #16",
    "hvc #1",
    //
    "Lspin:",
    "ldr x2, [x0, x1, lsl #3]",
    "add x2, x2, #1",
    "str x2, [x0, x1, lsl #3]",
    "b Lspin",
    //
    "Lring:",
    "ldr x2, [x0, x1, lsl #3]",
    "add x2, x2, #1",
    "str x2, [x0, x1, lsl #3]",
    "hvc #0",
    "b Lring",
    // Sleeps, and counts the host's interrupts. CPU 0 sets up what all of them share: 64 interrupts
    // from 64 on (SPIs 64..127), one for each CPU slot in `MAX_CPUS`.
    "Lidle:",
    "adr x3, Lvectors",
    "msr vbar_el1, x3",
    "mov x2, #0x08000000",
    "add x4, x0, #0x400",
    "cbnz x1, 3f",
    "mov w3, #0x12", // affinity routing, group 1
    "str w3, [x2]",
    "2: ldr w3, [x2]",
    "tbnz w3, #31, 2b",
    "mov w3, #-1", // group 1 (SPIs 64..127)
    "str w3, [x2, #0x88]",
    "str w3, [x2, #0x8c]",
    "mov w3, #0xaaaaaaaa", // edges (SPIs 64..127)
    "str w3, [x2, #0xc10]",
    "str w3, [x2, #0xc14]",
    "str w3, [x2, #0xc18]",
    "str w3, [x2, #0xc1c]",
    "mov w3, #0x80808080", // priority (SPIs 64..127)
    "add x5, x2, #0x440",
    "mov x6, #16",
    "20: str w3, [x5]", // plain store: a post-indexed store to the GIC stopped the machine on M4
    "add x5, x5, #4",
    "subs x6, x6, #1",
    "b.ne 20b",
    "dsb sy",
    "mov x3, #1",
    "stlr x3, [x4]",
    "3: ldar x3, [x4]",
    "cbz x3, 3b",
    // MPIDR affinity for CPU x1: Aff1 = id / 16, Aff0 = id % 16.
    "lsr x12, x1, #4",
    "lsl x12, x12, #8",
    "and x13, x1, #0xf",
    "orr x12, x12, x13",
    "mov x5, #0x0a000000", // find this CPU's redistributor, and wake it
    "4: ldr x3, [x5, #8]",
    "lsr x3, x3, #32",
    "cmp x3, x12",
    "b.eq 5f",
    "add x5, x5, #0x20000",
    "b 4b",
    "5: ldr w3, [x5, #0x14]",
    "and w3, w3, #0xfffffffd",
    "str w3, [x5, #0x14]",
    "6: ldr w3, [x5, #0x14]",
    "tbnz w3, #2, 6b",
    "mov x3, #7",
    "msr s3_0_c12_c12_5, x3", // ICC_SRE_EL1
    "isb",
    "mov x3, #0xff",
    "msr s3_0_c4_c6_0, x3", // ICC_PMR_EL1
    "mov x3, #1",
    "msr s3_0_c12_c12_7, x3", // ICC_IGRPEN1_EL1
    "isb",
    "add x5, x2, #0x6000", // this CPU's interrupt comes here
    "add x5, x5, #0x200",
    "str x12, [x5, x1, lsl #3]",
    "lsr x6, x1, #5",
    "add x6, x2, x6, lsl #2",
    "and x7, x1, #31",
    "lsl w3, w3, w7",
    "str w3, [x6, #0x108]",
    "dsb sy",
    "add x5, x0, #0x200",
    "mov x3, #1",
    "str x3, [x5, x1, lsl #3]",
    "7: wfi",
    "msr daifclr, #2",
    "isb",
    "msr daifset, #2",
    "b 7b",
    "Lon_host:",
    "mrs x9, s3_0_c12_c12_0", // ICC_IAR1_EL1
    "add x10, x1, #64",
    "cmp x9, x10",
    "b.eq 2f",
    "hvc #0x98",
    "2: ldr x10, [x0, x1, lsl #3]",
    "add x10, x10, #1",
    "str x10, [x0, x1, lsl #3]",
    "msr s3_0_c12_c12_1, x9", // ICC_EOIR1_EL1
    "eret",
    // Reads, runs and then writes the image whose address is in the first word.
    "Limage:",
    "ldr x9, [x0]",
    "ldr x2, [x9, #0x1000]",
    "str x2, [x0, #8]",
    "blr x9",
    "str x2, [x0, #16]",
    "mov x3, #99",
    "str x3, [x9, #0x1000]",
    "mov x3, #1",
    "str x3, [x0, #24]",
    "hvc #1",
    // Waits until the host publishes an image address at `[x0]`, then reads, runs and writes it.
    "Limage_wait:",
    "ldr x9, [x0]",
    "cbz x9, Limage_wait",
    "b Limage",
    //
    "Lclock:",
    "isb",
    "mrs x2, cntvct_el0",
    "str x2, [x0]",
    "hvc #1",
    // CPU 0 has the even turns, and CPU 1 the odd ones. Each compares the counter with the latest that anybody has read.
    "Lturns:",
    "ldar x2, [x0]",
    "and x3, x2, #1",
    "cmp x3, x1",
    "b.ne Lturns",
    "isb",
    "mrs x4, cntvct_el0",
    "ldr x5, [x0, #8]",
    "str x4, [x0, #8]",
    "cmp x4, x5",
    "b.hs 2f",
    "ldr x5, [x0, #16]",
    "add x5, x5, #1",
    "str x5, [x0, #16]",
    "2: add x2, x2, #1",
    "stlr x2, [x0]",
    "b Lturns",
    // In each register a number of its own.
    "Lfill:",
    "mov x0, #0x40",
    "mov sp, x0",
    "mov x0, #0x41",
    "msr sp_el0, x0",
    "mov x0, #0x42",
    "msr tpidr_el1, x0",
    "mov x0, #0x43",
    "msr elr_el1, x0",
    "mov x0, #0x44",
    "msr esr_el1, x0",
    "mov x0, #0x45",
    "msr far_el1, x0",
    "mov x0, #0x46",
    "msr cntv_cval_el0, x0",
    "mov x0, #0x800",
    "msr vbar_el1, x0",
    "mov x0, #0x3c4",
    "msr spsr_el1, x0",
    ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
    "mov x\\n, #\\n + 1",
    ".endr",
    "hvc #1",
    ".balign 4096",
);
unsafe extern "C" {
    // A Mac's linker expects the underscore, and nobody writes it.
    #[cfg_attr(target_os = "linux", link_name = "_guest")]
    static guest: [u64; GUEST_LEN / 8];
}
const GUEST_LEN: usize = 8192;
#[derive(Clone, Copy)]
enum Program {
    Halt,
    Spin,
    Ring,
    Idle,
    Image,
    Clock,
    ImageWait,
    Fill,
    Turns,
}
impl Program {
    fn start(self) -> u64 {
        // SAFETY: the words above, which nothing changes.
        CODE + unsafe { guest[self as usize] }
    }
}

const CODE: u64 = RAM_BASE.0;
// One page each.
const TABLE: u64 = CODE + 0x4000;
const DATA: u64 = CODE + 0x5000;
/// For a kernel file.
const KERNEL: u64 = CODE + 0x10_0000;

#[derive(Default)]
struct Rings(Mutex<Vec<(CpuId, ThreadId)>>, AtomicU64);
impl Bell for Rings {
    fn ring(&self, cpu: CpuId) {
        if self.1.fetch_add(1, SeqCst) < 100 {
            let here = thread::current().id();
            self.0.lock().unwrap().push((cpu, here));
        }
    }
}

/// macOS lets a process have one machine at a time, and the tests share a process.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|failed| failed.into_inner())
}
/// What both of the host's clocks say.
#[derive(Clone, Copy, Debug)]
struct Look {
    ticks: u64,
    wall: SystemTime,
}
impl Look {
    fn new() -> Look {
        let (ticks, wall) = (now(), SystemTime::now());
        Look { ticks, wall }
    }
}
struct Machine {
    vm: Arc<Vm>,
    /// Before it was there, and after.
    made: [Look; 2],
    facts: HostFacts,
    rings: Arc<Rings>,
    cpus: CpuCount,
    _alone: MutexGuard<'static, ()>,
}
fn config(cpus: u32) -> VmConfig {
    let cpus = CpuCount::new(cpus).unwrap();
    VmConfig { cpus, ram: RAM }
}
fn create(cfg: &VmConfig) -> Result<(Vm, HostFacts), CreateError> {
    Vm::create(cfg, (), Arc::new(Rings::default()))
}
impl Machine {
    /// With the programs loaded. The guest sees the first GiB, where the interrupt controller is,
    /// and the one that starts with RAM, each where it is.
    fn new(cpus: u32) -> Machine {
        let rings = Arc::new(Rings::default());
        Self::with_bell(cpus, rings.clone(), rings)
    }
    fn with_bell(cpus: u32, bell: Arc<dyn Bell>, rings: Arc<Rings>) -> Machine {
        let alone = alone();
        let begins = Look::new();
        let (vm, facts) = Vm::create(&config(cpus), (), bell).unwrap();
        let m = Machine {
            vm: Arc::new(vm),
            made: [begins, Look::new()],
            facts,
            rings,
            cpus: config(cpus).cpus,
            _alone: alone,
        };
        // SAFETY: the two pages above.
        let code = bytes_of(unsafe { &guest });
        m.bytes(CODE, GUEST_LEN as u64).copy_from(code);
        const DEVICE: u64 = 3 << 53 | 0x405;
        const NORMAL: u64 = 0x701;
        m.set(TABLE, DEVICE);
        m.set(TABLE + (CODE >> 30) * 8, CODE | NORMAL);
        m
    }
    /// What the guest's counter may say, if it was read between two looks at the host's. It has been 0 while somebody made the
    /// machine.
    fn between(&self, before: u64, after: u64) -> RangeInclusive<u64> {
        let [begins, made] = self.made;
        before.saturating_sub(made.ticks)..=after - begins.ticks
    }
    fn bytes(&self, at: u64, len: u64) -> carrick_wire::Racy<'_> {
        self.vm.ram().bytes(Gpa(at), len).unwrap()
    }
    fn set(&self, at: u64, word: u64) {
        self.bytes(at, 8).write(0, &word).unwrap();
    }
    fn get(&self, at: u64) -> u64 {
        self.bytes(at, 8).read(0).unwrap()
    }
    fn entry(&self, start: u64) -> EntryState {
        let register = |register, value| RegisterValue {
            register,
            _pad: 0,
            value,
        };
        EntryState {
            pc: start,
            record: DATA,
            registers: vec![
                register(arm64::MAIR_EL1, 0x00ff),
                // 39 bits, 4 KiB pages, tables read through the caches, 36 physical bits.
                register(arm64::TCR_EL1, 1 << 32 | 1 << 23 | 0x3500 | 25),
                register(arm64::TTBR0_EL1, TABLE),
                // Translation and caches on. Bits 7 and 8, ITD and SED, are reserved as 1 on a CPU that runs no
                // 32-bit programs (Arm `SCTLR_EL1`), and no Mac's does. An M4 reads them as 1, whatever was written.
                register(arm64::SCTLR_EL1, 0x30d5_1985),
            ],
        }
    }
    /// For a machine with one CPU, on this thread.
    fn bind(&self, start: u64) -> (<Vm as Backend>::Cpu, Sealed) {
        let (roster, mut seats) = Roster::new(self.cpus);
        let entry = self.entry(start);
        let cpu = self.vm.bind(seats.pop().unwrap(), &entry).unwrap();
        (cpu, roster.all_bound().unwrap())
    }
    /// Runs every CPU on a thread of its own while `f` runs here. Each kick is counted, and the
    /// last one ends it. Also returns how often each stopped.
    fn while_running(&self, program: Program, f: impl FnOnce(&[AtomicU64])) {
        self.while_each_runs(|_| self.entry(program.start()), f)
    }
    /// The same, and each CPU begins where `entry` says.
    fn while_each_runs(&self, entry: impl Fn(CpuId) -> EntryState, f: impl FnOnce(&[AtomicU64])) {
        let (roster, seats) = Roster::new(self.cpus);
        let stops: Arc<Vec<AtomicU64>> = Arc::new(seats.iter().map(|_| 0.into()).collect());
        let over = Arc::new(AtomicBool::new(false));
        let (done, news) = channel::<()>();
        for seat in seats {
            let (vm, roster, entry) = (self.vm.clone(), roster.clone(), entry(seat.id()));
            let (stops, over, done) = (stops.clone(), over.clone(), done.clone());
            thread::spawn(move || {
                let _done = done;
                run_cpu(vm, roster, seat, &entry, &|cpu, stop| {
                    let id = cpu.seat().id();
                    assert!(matches!(stop, Stop::Kicked), "{stop:?}");
                    stops[id.0 as usize].fetch_add(1, SeqCst);
                    if over.load(SeqCst) {
                        Next::Leave
                    } else {
                        Next::Again
                    }
                });
            });
        }
        drop(done);
        f(&stops);
        over.store(true, SeqCst);
        (0..self.cpus.get()).for_each(|cpu| self.vm.kick(CpuId(cpu)));
        let end = news.recv_timeout(STUCK);
        assert_eq!(end, Err(RecvTimeoutError::Disconnected));
    }
}
/// Looks until it is so. It fails if that never happens.
fn until(what: &str, mut so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !so() {
        assert!(start.elapsed() < STUCK, "{what}");
        std::hint::spin_loop();
    }
}
/// A different short time on each call, up to 0.7 ms, so that rounds don't fall into step with the
/// guest.
fn pause(round: u64) {
    let ticks = round.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 50;
    let start = now();
    while now() - start < ticks {}
}
#[cfg_attr(
    target_os = "macos",
    expect(deprecated, reason = "the replacement is one more crate, for one call")
)]
/// The host's own counter.
fn now() -> u64 {
    #[cfg(target_os = "macos")]
    // SAFETY: always allowed.
    return unsafe { libc::mach_absolute_time() };
    #[cfg(target_os = "linux")]
    {
        let now;
        // SAFETY: Linux lets every program read it.
        unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) now, options(nostack)) };
        now
    }
}

#[test]
fn the_guest_rings_and_stops() {
    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(Program::Halt.start());
    let stop = cpu.run(&all);
    assert!(
        matches!(stop, Stop::Halted(HaltCode(0x0102_0304))),
        "{stop:?}"
    );
    let here = thread::current().id();
    assert_eq!(*m.rings.0.lock().unwrap(), [(CpuId(0), here); 3]);
    assert_eq!(m.vm.exits(), 3 + 1, "each ring, and the end");
    let RegisterFile(registers) = cpu.registers().unwrap();
    let value = |name| registers.iter().find(|r| r.0 == name).unwrap().1;
    let some = ["X0", "X1", "X3", "X19"].map(value);
    assert_eq!(some, [0x0102_0304, 0, 0, 0x1122_3344_5566_7788]);
}

/// Whoever reads the wreck finds each register under its own name.
#[test]
fn a_dead_cpu_shows_its_registers() {
    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(Program::Fill.start());
    let stop = cpu.run(&all);
    assert!(matches!(stop, Stop::Halted(HaltCode(1))), "{stop:?}");
    let RegisterFile(mut registers) = cpu.registers().unwrap();
    let mut remove = |name| {
        let place = registers.iter().position(|r| r.0 == name).expect(name);
        registers.remove(place).1
    };
    let (pc, flags) = (remove("PC"), remove("CPSR"));
    let program = Program::Fill.start()..Program::Fill.start() + 0x100;
    assert!(program.contains(&pc), "PC={pc:#x}");
    assert_eq!(flags & 0x3cf, arm64::START_FLAGS, "CPSR={flags:#x}");
    let wreck = Wreck {
        why: "it halted".to_owned(),
        crashes: Vec::new(),
        registers: vec![(CpuId(0), RegisterFile(registers))],
        stood: None,
        left_behind: Vec::new(),
    };
    let mut want = "it halted\ncpu 0 registers:".to_owned();
    for n in 0..=30 {
        want += &format!(" X{n}={:#x}", n + 1);
    }
    want += &format!(
        " SCTLR_EL1=0x30d51985 TCR_EL1=0x100803519 MAIR_EL1=0xff TTBR0_EL1={TABLE:#x} TTBR1_EL1=0x0 \
         VBAR_EL1=0x800 TPIDR_EL1=0x42 SP_EL0=0x41 SP_EL1=0x40 ELR_EL1=0x43 SPSR_EL1=0x3c4 ESR_EL1=0x44 \
         FAR_EL1=0x45 CNTV_CVAL_EL0=0x46"
    );
    assert_eq!(wreck.to_string(), want);
}

#[test]
fn a_kick_before_entry_runs_nothing() {
    let m = Machine::new(1);
    m.vm.kick(CpuId(0));
    // `Program::Halt` ends by itself after ringing three times, so a missed kick fails at once
    // instead of spinning for ever.
    let (mut cpu, all) = m.bind(Program::Halt.start());
    assert!(matches!(cpu.run(&all), Stop::Kicked), "before `bind`");
    for _ in 0..3 {
        // Two merge, and none is left over.
        m.vm.kick(CpuId(0));
        m.vm.kick(CpuId(0));
        assert!(matches!(cpu.run(&all), Stop::Kicked), "before `run`");
        assert_eq!(m.rings.1.load(SeqCst), 0, "the guest ran");
    }
    // Without a kick it does run, and no kick was left over.
    assert!(matches!(cpu.run(&all), Stop::Halted(HaltCode(0x0102_0304))));
    assert_eq!(m.rings.1.load(SeqCst), 3);
    // Nobody is there any more, and that is no error.
    drop(cpu);
    m.vm.kick(CpuId(0));
}

/// Kicks every CPU at odd moments, and waits for each kick to arrive before the next.
fn no_kick_is_lost(program: Program, cpus: u32, rounds: u64) {
    let m = Machine::new(cpus);
    m.while_running(program, |stops| {
        for round in 1..=rounds {
            for (cpu, stops) in stops.iter().enumerate() {
                pause(round * 4 + cpu as u64);
                let before = stops.load(SeqCst);
                m.vm.kick(CpuId(cpu as u32));
                until("a kick was lost", || stops.load(SeqCst) > before);
            }
        }
    });
}
#[test]
fn no_kick_is_lost_while_the_guest_works() {
    no_kick_is_lost(Program::Spin, 4, 2000);
}
#[test]
fn no_kick_is_lost_while_the_guest_rings() {
    no_kick_is_lost(Program::Ring, 4, 2000);
}
#[test]
fn no_kick_is_lost_while_the_guest_sleeps() {
    no_kick_is_lost(Program::Idle, 4, 2000);
}
#[test]
fn no_kick_is_lost_on_more_than_sixteen_cpus() {
    no_kick_is_lost(Program::Idle, 20, 100);
}

fn interrupt_wakes_sleeping_cpus(cpus: u32, rounds: u64) {
    let m = Machine::new(cpus);
    // Too early: dropped before the guest turns its controller on, and no error.
    m.vm.interrupt(CpuId(0));
    m.while_running(Program::Idle, |stops| {
        let word = |cpu: usize| DATA + cpu as u64 * 8;
        for cpu in 0..stops.len() {
            until("a CPU never came up", || m.get(word(cpu) + 0x200) == 1);
        }
        let mut seen: Vec<u64> = (0..stops.len()).map(|cpu| m.get(word(cpu))).collect();
        for round in 1..=rounds {
            for cpu in 0..stops.len() {
                pause(round * 4 + cpu as u64);
                m.vm.interrupt(CpuId(cpu as u32));
                until("an interrupt was lost", || m.get(word(cpu)) > seen[cpu]);
                for (other, &before) in seen.iter().enumerate() {
                    if other != cpu {
                        assert_eq!(
                            m.get(word(other)),
                            before,
                            "interrupt for cpu {cpu} also woke cpu {other} on round {round}"
                        );
                    }
                }
                seen[cpu] = m.get(word(cpu));
            }
        }
        let all: u64 = stops.iter().map(|s| s.load(SeqCst)).sum();
        assert_eq!(all, 0, "it left for the host");
    });
}
#[test]
fn an_interrupt_wakes_a_sleeping_cpu() {
    interrupt_wakes_sleeping_cpus(4, 2000);
}
/// From CPU 16 on, `MPIDR_EL1` uses its second affinity level (`Aff1 = id / 16`).
#[test]
fn an_interrupt_wakes_more_than_sixteen_cpus() {
    interrupt_wakes_sleeping_cpus(20, 200);
}

/// 2 MiB with a function at the start, which puts 0x1234 into X2, and `word` at 0x1000.
fn image(word: u64) -> (ImageFile, File) {
    static MADE: AtomicU32 = AtomicU32::new(0);
    let name = [std::process::id(), MADE.fetch_add(1, SeqCst)].map(|n| n.to_string());
    let path = std::env::temp_dir().join(format!("carrick-hvf-{}", name.join("-")));
    let mut bytes = vec![0; BLOCK as usize];
    bytes[..8].copy_from_slice(&code(&[0xd282_4682, 0xd65f_03c0]));
    bytes[0x1000..0x1008].copy_from_slice(bytes_of(&word));
    let mut file = File::create_new(&path).unwrap();
    file.write_all(&bytes).unwrap();
    let files = [(); 2].map(|_| File::open(&path).unwrap());
    std::fs::remove_file(&path).unwrap();
    let [mapped, kept] = files;
    (ImageFile::open(&mapped).unwrap(), kept)
}
fn code(instructions: &[u32]) -> Vec<u8> {
    let bytes = instructions.iter().flat_map(bytes_of);
    bytes.copied().collect()
}

#[test]
fn a_mapped_image_runs_code_and_a_write_to_it_stops_the_machine() {
    let m = Machine::new(1);
    let (first, _) = image(1);
    let (second, file) = image(0x5555_6666_7777_8888);
    assert_eq!(m.vm.map_image(first).unwrap(), m.facts.images_base);
    let at = m.vm.map_image(second).unwrap();
    assert_eq!(at.0, m.facts.images_base.0 + BLOCK);

    m.set(DATA, at.0);
    let (mut cpu, all) = m.bind(Program::Image.start());
    let Stop::Broken(BackendFault(why)) = cpu.run(&all) else {
        panic!("the write was let through")
    };
    let place = format!("{:#x}", at.0 + 0x1000);
    assert!(why.contains("wrote") && why.contains(&place), "{why}");
    assert_eq!(m.get(DATA + 8), 0x5555_6666_7777_8888, "read");
    assert_eq!(m.get(DATA + 16), 0x1234, "run");
    assert_eq!(m.get(DATA + 24), 0, "it went on after the write");
    let mut now = [0; 8];
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut now, 0x1000).unwrap();
    let now: Option<u64> = Cursor::new(&now).take();
    assert_eq!(now, Some(0x5555_6666_7777_8888), "the file");
}

/// A kernel file with one segment.
fn kernel(at: u64, text: &[u8]) -> KernelFile {
    let note = ElfNote::new(KernelNote {
        protocol: PROTOCOL,
        machine: Vm::MACHINE.0.into(),
        personalities: [PersonalityName::of(b"toy"); 4],
        registers: [RegisterValue {
            register: 0,
            _pad: 0,
            value: 0,
        }; 12],
    });
    let header = FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine: Vm::MACHINE,
        version: 1,
        entry: Address(at),
        segments: FileOffset(size_of::<FileHeader>() as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: size_of::<FileHeader>() as u16,
        segment_len: size_of::<Segment>() as u16,
        segment_count: 2,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    };
    let segment = |kind, offset: usize, len: usize| Segment {
        kind,
        flags: SegmentFlags(5),
        offset: FileOffset(offset as u64),
        address: Address(at),
        physical: Address(at),
        file_len: len as u64,
        memory_len: len as u64,
        align: 4,
    };
    let first = size_of::<FileHeader>() + 2 * size_of::<Segment>();
    let after = first + size_of::<ElfNote>();
    let elf = [
        bytes_of(&header),
        bytes_of(&segment(SegmentKind::NOTE, first, size_of::<ElfNote>())),
        bytes_of(&segment(SegmentKind::LOAD, after, text.len())),
        bytes_of(&note),
        text,
    ]
    .concat();
    KernelFile::parse(&elf, Vm::MACHINE).unwrap()
}

/// Loading a kernel writes code through this process's data cache. The guest's CPU fetches from
/// another one, which may still have what was there before.
#[test]
fn a_freshly_loaded_kernel_runs() {
    let m = Machine::new(1);
    let start = Start {
        cpus: m.cpus,
        facts: &m.facts,
        seed: [0; 32],
        wall: WallTime(0),
        own: 0,
    };
    let load = |n: u32| {
        // mov x2, #n; str x2, [x0]; hvc #1; and back to the start.
        let text = code(&[0xd280_0002 | n << 5, 0xf900_0002, 0xd400_0022, 0x17ff_fffd]);
        let loaded = kernel(KERNEL, &text).load(m.vm.ram(), &start);
        loaded.unwrap().entry
    };
    let (mut cpu, all) = m.bind(load(1).pc);
    for n in 1..=1000 {
        load(n);
        let stop = cpu.run(&all);
        // Each kernel halts with the address of the data page as its code.
        assert!(matches!(stop, Stop::Halted(_)), "{stop:?}");
        assert_eq!(m.get(DATA), n as u64, "an old kernel ran");
    }
}

/// The host's counter has been running for longer. A later machine begins at 0 too, whatever the first one's says by then.
#[test]
fn a_counter_begins_with_its_machine() {
    for _ in 0..2 {
        let m = Machine::new(1);
        let (mut cpu, all) = m.bind(Program::Clock.start());
        let before = now();
        assert!(matches!(cpu.run(&all), Stop::Halted(_)));
        let (may, says) = (m.between(before, now()), m.get(DATA));
        assert!(
            may.contains(&says),
            "the guest's counter says {says}, and not one of {may:?}"
        );

        // Somebody may set the wall clock a little meanwhile.
        const ABOUT: Duration = Duration::from_secs(1);
        let [begins, made] = m.made;
        let may = wall_time(begins.wall - ABOUT)..=wall_time(made.wall + ABOUT);
        let says = wall_at_zero(m.facts.counter_hz, || m.vm.now(), SystemTime::now);
        assert!(
            may.contains(&says),
            "the wall clock said {says:?} when the counter was 0, and not one of {may:?}"
        );
    }
}
/// They take turns, and each reads the counter after the other has.
#[test]
fn two_cpus_never_see_time_go_back() {
    const TURNS: u64 = 10_000;
    let m = Machine::new(2);
    m.while_running(Program::Turns, |_| {
        until("the CPUs' turns", || m.get(DATA) >= TURNS);
    });
    let [_, latest, backwards] = [0, 8, 16].map(|at| m.get(DATA + at));
    assert_eq!(backwards, 0, "time went back, and at last it was {latest}");
}
/// It's as fast as the machine says.
#[test]
fn the_counter_keeps_its_speed() {
    let m = Machine::new(1);
    let (start, ticks) = (Instant::now(), now());
    #[expect(
        clippy::disallowed_methods,
        reason = "it compares two clocks over a time, so time has to pass"
    )]
    thread::sleep(Duration::from_millis(100));
    let (ticks, time) = (now() - ticks, start.elapsed());
    let ratio = ticks as f64 / time.as_secs_f64() / m.facts.counter_hz.get() as f64;
    assert!((0.99..1.01).contains(&ratio), "{ratio}");
}

/// Only a Mac refuses it.
#[cfg(target_os = "macos")]
#[test]
fn a_second_machine_is_refused_by_name() {
    let m = Machine::new(1);
    let second = create(&config(1)).err();
    assert!(
        matches!(second, Some(CreateError::OnePerProcess)),
        "{second:?}"
    );
    // The first is none the worse for it, and makes room when it goes.
    let (mut cpu, all) = m.bind(Program::Halt.start());
    assert!(matches!(cpu.run(&all), Stop::Halted(_)));
    drop(cpu);
    drop(m);
    drop(Machine::new(1));
}

#[test]
fn what_cannot_work_is_refused_at_once() {
    let m = Machine::new(1);
    // A register that only another CPU's leaf knows.
    let mut entry = m.entry(Program::Spin.start());
    entry.registers[0].register = 0x7777;
    let (_, mut seats) = Roster::new(m.cpus);
    let Err(CpuError(why)) = m.vm.bind(seats.pop().unwrap(), &entry) else {
        panic!("it was accepted")
    };
    assert!(why.to_string().contains("0x7777"), "{why}");

    // Out-of-range CPU ids must panic before touching anything.
    for (name, call) in [
        (
            "kick",
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.vm.kick(CpuId(99)))),
        ),
        (
            "interrupt",
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.vm.interrupt(CpuId(99)))),
        ),
    ] {
        let err = call.unwrap_err();
        let msg = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(msg.contains("CPU 99"), "{name}: {msg}");
    }
}

/// The kernel sees 512 GiB, however much more this CPU could address.
#[test]
fn more_than_the_window_is_refused() {
    let _alone = alone();
    let with = |ram| create(&VmConfig { ram, ..config(1) });
    let most = |ram| match with(ram).err() {
        Some(CreateError::TooMuch { most }) => most,
        other => panic!("{ram:#x} bytes: {other:?}"),
    };
    let all = most(1 << 52);
    assert!(all >= 32 << 30, "{all:#x}");
    assert_eq!(most(all + BLOCK), all);
    let (vm, facts) = with(all).unwrap();
    assert_eq!((facts.max_ram, vm.ram().len()), (all, all));
    let end = facts.images_base.0 + facts.images_len;
    assert!(end <= REACH, "images end at {end:#x}");
}

#[test]
fn two_cpus_cannot_share_one_thread() {
    let m = Machine::new(2);
    let (_, mut seats) = Roster::new(m.cpus);
    let second = seats.pop().unwrap();
    let first = seats.pop().unwrap();
    let cpu0 = m.vm.bind(first, &m.entry(Program::Halt.start())).unwrap();
    let Err(CpuError(why)) = m.vm.bind(second, &m.entry(Program::Halt.start())) else {
        panic!("second CPU was allowed on the same thread");
    };
    // HVF itself may refuse the second `hv_vcpu_create` (`HV_BUSY`, `Other`) before `Kick::listen`
    // returns `AlreadyExists`; either way the second bind must be refused.
    #[cfg(target_os = "macos")]
    let is_busy = why.to_string().contains(&format!(
        "{:#x}",
        applevisor_sys::hv_error_t::HV_BUSY as applevisor_sys::hv_return_t
    ));
    #[cfg(target_os = "linux")]
    let is_busy = false;
    assert!(
        is_busy || why.kind() == std::io::ErrorKind::AlreadyExists,
        "{why}"
    );
    drop(cpu0);
}

#[test]
fn odd_drop_orders_free_the_machine() {
    let alone = alone();
    let (vm, _) = create(&config(1)).unwrap();
    let vm = Arc::new(vm);
    let ram = vm.ram().clone();
    // Bound, never run, and outlives the caller's handle to the machine.
    let (_, mut seats) = Roster::new(config(1).cpus);
    let entry = EntryState {
        pc: RAM_BASE.0,
        record: DATA,
        registers: vec![],
    };
    let cpu = vm.bind(seats.pop().unwrap(), &entry).unwrap();
    let kick_target = vm.clone();
    drop(vm);
    drop(cpu);
    kick_target.kick(CpuId(0));
    drop(kick_target);
    // RAM stays valid after the VM is destroyed.
    let mut word = [0; 8];
    ram.bytes(RAM_BASE, 8).unwrap().copy_to(&mut word);
    drop(alone);

    // And the old VM really is gone while `ram` is still held.
    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(Program::Halt.start());
    assert!(matches!(cpu.run(&all), Stop::Halted(_)));
    drop(cpu);
    drop(m);
    drop(ram);
}

#[test]
fn a_seat_past_the_machine_is_refused() {
    let m = Machine::new(1);
    let (_, mut seats) = Roster::new(CpuCount::new(2).unwrap());
    let seat1 = seats.remove(1);
    let entry = m.entry(Program::Halt.start());
    let Err(CpuError(why)) = m.vm.bind(seat1, &entry) else {
        panic!("a seat past the machine size was accepted");
    };
    assert!(why.to_string().contains("exceeds machine size"), "{why}");
}

#[test]
fn images_mapped_while_a_cpu_runs_work() {
    let m = Machine::new(2);
    let (roster, mut seats) = Roster::new(m.cpus);
    let seat0 = seats.remove(0);
    let seat1 = seats.remove(0);
    let entry0 = m.entry(Program::Spin.start());
    let mut entry1 = m.entry(Program::ImageWait.start());
    let slot = DATA + 0x100;
    entry1.record = slot;
    let over = Arc::new(AtomicBool::new(false));
    let (tx1, rx1) = channel::<Stop>();

    let h0 = {
        let (vm, roster, over) = (m.vm.clone(), roster.clone(), over.clone());
        thread::spawn(move || {
            run_cpu(vm, roster, seat0, &entry0, &|_, stop| {
                assert!(matches!(stop, Stop::Kicked), "{stop:?}");
                if over.load(SeqCst) {
                    Next::Leave
                } else {
                    Next::Again
                }
            });
        })
    };
    let h1 = {
        let (vm, roster) = (m.vm.clone(), roster.clone());
        thread::spawn(move || {
            run_cpu(vm, roster, seat1, &entry1, &|_, stop| {
                let _ = tx1.send(stop);
                Next::Leave
            });
        })
    };

    until("cpu 0 never started spinning", || m.get(DATA) > 0);
    let mut last_at = Gpa(0);
    for n in 1..=50u64 {
        let (img, _) = image(n);
        last_at = m.vm.map_image(img).unwrap();
    }
    let before = m.get(DATA);
    m.set(slot, last_at.0);
    let stop1 = rx1.recv_timeout(STUCK).expect("cpu 1 never stopped");
    let Stop::Broken(BackendFault(why)) = stop1 else {
        panic!("expected write fault on image, got {stop1:?}");
    };
    let place = format!("{:#x}", last_at.0 + 0x1000);
    assert!(why.contains("wrote") && why.contains(&place), "{why}");
    assert_eq!(m.get(slot + 8), 50, "read");
    assert_eq!(m.get(slot + 16), 0x1234, "run");
    assert_eq!(m.get(slot + 24), 0, "it went on after the write");
    until("cpu 0 stopped advancing", || m.get(DATA) > before);
    over.store(true, SeqCst);
    m.vm.kick(CpuId(0));
    h0.join().unwrap();
    h1.join().unwrap();
}

#[test]
fn a_panicking_cpu_ends_the_machine() {
    struct PanicOnZero;
    impl Bell for PanicOnZero {
        fn ring(&self, cpu: CpuId) {
            if cpu == CpuId(0) {
                panic!("doorbell boom");
            }
        }
    }

    let m = Machine::with_bell(2, Arc::new(PanicOnZero), Arc::new(Rings::default()));

    let (roster, mut seats) = Roster::new(m.cpus);
    let seat0 = seats.remove(0);
    let seat1 = seats.remove(0);
    let entry0 = m.entry(Program::Ring.start());
    let entry1 = m.entry(Program::Spin.start());
    let (done1, rx1) = channel::<()>();

    let h0 = {
        let (vm, roster) = (m.vm.clone(), roster.clone());
        thread::spawn(move || {
            run_cpu(vm, roster, seat0, &entry0, &|_, stop| {
                panic!("unexpected stop on cpu 0: {stop:?}");
            });
        })
    };
    let h1 = {
        let (vm, roster) = (m.vm.clone(), roster.clone());
        thread::spawn(move || {
            run_cpu(vm, roster, seat1, &entry1, &|_, stop| {
                panic!("run_cpu must exit after a peer panics instead of delivering {stop:?}");
            });
            let _ = done1.send(());
        })
    };

    // CPU 1 must leave on its own once CPU 0 panics, with no kick from the caller.
    assert_eq!(rx1.recv_timeout(STUCK), Ok(()));
    let err = h0.join().expect_err("cpu 0 should have panicked");
    let msg = err
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| err.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("");
    assert!(msg.contains("doorbell boom"), "{msg}");
    h1.join().unwrap();
    drop(m);

    // And a fresh machine works after the panic.
    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(Program::Halt.start());
    assert!(matches!(cpu.run(&all), Stop::Halted(_)));
}
