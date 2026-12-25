//! The adapter, against the host's KVM. The guest is a few instructions for each test, and writes
//! its numbers out, so it also checks the ones in `carrick_wire::x86`.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick_kvm::{Kvm, KvmCpu, KvmOptions};
use carrick_machine::*;
use carrick_wire::{
    Cursor, REACH, bytes_of,
    x86::{FLUSHES_PARKED, StealTime},
};
use std::{
    arch::{
        global_asm,
        x86_64::{_mm_lfence, _rdtsc},
    },
    fs::File,
    io::{ErrorKind, Write},
    mem::{MaybeUninit, zeroed},
    ops::RangeInclusive,
    panic::resume_unwind,
    ptr::null_mut,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst},
        mpsc::channel,
    },
    thread::{self, ThreadId},
    time::{Duration, Instant, SystemTime},
};

const BLOCK: u64 = 2 << 20;
const RAM: u64 = 2 * BLOCK;
const SIGNAL: i32 = libc::SIGUSR1;
/// Nothing here takes this long unless it is stuck.
const STUCK: Duration = Duration::from_secs(20);

// Every program starts with RDI at the data page and RSI as its CPU's number.
global_asm!(
    ".globl guest, guest_end, halt_with_registers, spin, ring, idle, on_host, use_image",
    ".globl read_clock, take_turns, read_cpuid, report_steal, read_hidden_msr, on_gp, fill_registers, never_ends",
    ".balign 4096",
    "guest:",
    "halt_with_registers:",
    "mov ecx, 3",
    "2: out 0x10, al",
    "dec ecx",
    "jnz 2b",
    "mov rbx, 0x1122334455667788",
    "mov eax, 0x01020304",
    "out 0x14, eax",
    "ud2",
    // In each register a number of its own.
    "fill_registers:",
    "mov eax, 0x2222",
    "mov cr2, rax",
    "mov edx, 0",
    "mov ecx, 0xc0000100", // the base of FS
    "mov eax, 0xf5000",
    "wrmsr",
    "mov ecx, 0xc0000101", // and of GS
    "mov eax, 0x65000",
    "wrmsr",
    "mov rcx, 2",
    "mov rdx, 3",
    "mov rbx, 4",
    "mov rsp, 5",
    "mov rbp, 6",
    "mov rsi, 7",
    "mov rdi, 8",
    "mov r8, 9",
    "mov r9, 10",
    "mov r10, 11",
    "mov r11, 12",
    "mov r12, 13",
    "mov r13, 14",
    "mov r14, 15",
    "mov r15, 16",
    "stc", // the only flag that is set
    "mov eax, 1",
    "out 0x14, eax",
    "ud2", // nothing here handles that, nor the faults that come of it
    //
    "spin:",
    "inc qword ptr [rdi + rsi * 8]",
    "jmp spin",
    //
    "ring:",
    "inc qword ptr [rdi + rsi * 8]",
    "out 0x10, al",
    "jmp ring",
    // Sleeps, and counts the host's interrupts.
    "idle:",
    "lgdt [rdi + 0x806]",
    "lidt [rdi + 0x816]",
    "lea rax, [rsi + 1]",
    "shl rax, 8",
    "lea rsp, [rdi + rax + 0x900]",
    "mov ecx, 0x1b", // x2APIC on
    "rdmsr",
    "or eax, 0xc00",
    "wrmsr",
    "xor edx, edx",
    "mov ecx, 0x80f", // and enabled, with 0xff for spurious interrupts
    "mov eax, 0x1ff",
    "wrmsr",
    "mov qword ptr [rdi + rsi * 8 + 0x200], 1",
    "2: sti",
    "hlt",
    "jmp 2b",
    "on_host:",
    "inc qword ptr [rdi + rsi * 8]",
    "mov ecx, 0x80b", // end of interrupt
    "xor eax, eax",
    "xor edx, edx",
    "wrmsr",
    "iretq",
    // An interrupt that nobody finishes. No other one comes meanwhile.
    "never_ends:",
    "hlt",
    "jmp never_ends",
    // Reads, runs and then writes the image whose address is in the first word.
    "use_image:",
    "mov rbx, [rdi]",
    "lea rsp, [rdi + 0x1000]",
    "mov rax, [rbx + 0x1000]",
    "mov [rdi + 8], rax",
    "call rbx",
    "mov [rdi + 16], rax",
    "mov qword ptr [rbx + 0x1000], 99",
    "mov qword ptr [rdi + 24], 1",
    "out 0x14, eax",
    //
    "read_clock:",
    "lfence",
    "rdtsc",
    "shl rdx, 32",
    "or rax, rdx",
    "mov [rdi], rax",
    "out 0x14, eax",
    // CPU 0 has the even turns, and CPU 1 the odd ones. Each compares the counter with the latest that anybody has read. The
    // words are those of `Turns`, which does the same on the host.
    "take_turns:",
    "2: mov rax, [rdi]",
    "and eax, 1",
    "cmp rax, rsi",
    "jne 2b",
    "lfence",
    "rdtsc",
    "shl rdx, 32",
    "or rax, rdx",
    // The probe: the smallest step from the other's reading to mine, for each of the two, as a signed number.
    "mov rdx, rax",
    "sub rdx, [rdi + 8]",
    "cmp rdx, [rdi + rsi * 8 + 32]",
    "jge 4f",
    "mov [rdi + rsi * 8 + 32], rdx",
    "4: cmp rax, [rdi + 8]",
    "jae 3f",
    "inc qword ptr [rdi + 16]",
    "mov rdx, [rdi + 8]",
    "sub rdx, rax",
    "cmp rdx, [rdi + 24]",
    "jbe 3f",
    "mov [rdi + 24], rdx",
    "3: mov [rdi + 8], rax",
    "inc qword ptr [rdi]",
    "jmp 2b",
    // For each (function, index) from the first word on, until a function of all ones.
    "read_cpuid:",
    "mov eax, [rdi]",
    "cmp eax, -1",
    "je 2f",
    "mov ecx, [rdi + 4]",
    "cpuid",
    "mov [rdi + 8], eax",
    "mov [rdi + 12], ebx",
    "mov [rdi + 16], ecx",
    "mov [rdi + 20], edx",
    "add rdi, 24",
    "jmp read_cpuid",
    "2: out 0x14, eax",
    // KVM's record goes to byte 64 of the data page.
    "report_steal:",
    "lea rax, [rdi + 65]",
    "mov rdx, rax",
    "shr rdx, 32",
    "mov ecx, 0x4b564d03",
    "wrmsr",
    "3: inc qword ptr [rdi]",
    "jmp 3b",
    // Reads an unadvertised KVM PV MSR (KVM_FEATURE_CLOCKSOURCE2); must #GP when enforced.
    "read_hidden_msr:",
    "lgdt [rdi + 0x806]",
    "lidt [rdi + 0x816]",
    "lea rsp, [rdi + 0x1000]",
    "mov ecx, 0x4b564d01",
    "rdmsr",
    "out 0x14, eax",
    "on_gp:",
    "mov qword ptr [rdi], 1",
    "add rsp, 8",
    "add qword ptr [rsp], 2",
    "iretq",
    "guest_end:",
    ".balign 4096",
);
unsafe extern "C" {
    static guest: [u8; 4096];
    static guest_end: u8;
    static halt_with_registers: u8;
    static fill_registers: u8;
    static spin: u8;
    static ring: u8;
    static idle: u8;
    static on_host: u8;
    static never_ends: u8;
    static use_image: u8;
    static read_clock: u8;
    static take_turns: u8;
    static read_cpuid: u8;
    static report_steal: u8;
    static read_hidden_msr: u8;
    static on_gp: u8;
}
macro_rules! at {
    // SAFETY: only its address is taken.
    ($program:ident) => {
        CODE + (&raw const $program as u64) - (&raw const guest as u64)
    };
}

// One page each.
const CODE: u64 = RAM_BASE.0;
const ROOT: u64 = CODE + 0x1000;
const DATA: u64 = CODE + 0x4000;
const IDT: u64 = CODE + 0x6000;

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
    kvm: Arc<Kvm>,
    /// Before it was there, and after.
    made: [Look; 2],
    facts: HostFacts,
    rings: Arc<Rings>,
    cpus: CpuCount,
    /// Where the first two CPUs stay, if it matters.
    cores: Option<[Core; 2]>,
}
impl Drop for Machine {
    fn drop(&mut self) {
        let refusals = self.kvm.entry_refusals();
        if refusals > 0 {
            let moves = self.kvm.entry_moves();
            println!(
                "kvm test machine: host refused entry {refusals} time(s), threads went to another host CPU {moves}"
            );
        }
    }
}
fn config(cpus: u32) -> VmConfig {
    let cpus = CpuCount::new(cpus).unwrap();
    VmConfig { cpus, ram: RAM }
}
fn create(cfg: &VmConfig, kick_signal: i32) -> Result<(Kvm, HostFacts), CreateError> {
    Kvm::create(cfg, KvmOptions { kick_signal }, Arc::new(Rings::default()))
}
impl Machine {
    /// With the programs loaded, and the first GiB from RAM's start mapped where it is.
    fn new(cpus: u32) -> Machine {
        Machine::with_signal(cpus, SIGNAL)
    }
    fn with_signal(cpus: u32, kick_signal: i32) -> Machine {
        let rings = Arc::new(Rings::default());
        let own = KvmOptions { kick_signal };
        let begins = Look::new();
        let (kvm, facts) = Kvm::create(&config(cpus), own, rings.clone()).unwrap();
        let m = Machine {
            kvm: Arc::new(kvm),
            made: [begins, Look::new()],
            facts,
            rings,
            cpus: config(cpus).cpus,
            cores: None,
        };
        assert!(
            (&raw const guest_end as usize) - (&raw const guest as usize) <= 4096,
            "guest stubs exceeded one page"
        );
        // SAFETY: the page of code above.
        m.bytes(CODE, 4096).copy_from(unsafe { &guest });
        m.set(ROOT, ROOT + 0x1000 + 3);
        m.set(ROOT + 0x1000 + (CODE >> 30) * 8, ROOT + 0x2000 + 3);
        for i in 0..512 {
            m.set(ROOT + 0x2000 + i * 8, (CODE + i * BLOCK) | 0x83);
        }
        // The tables for `idle` and `read_hidden_msr`: no, code and data segments, and gates at
        // 13 (#GP) and 0x40 (host interrupt).
        for (i, segment) in [0, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff]
            .into_iter()
            .enumerate()
        {
            m.set(DATA + 0x820 + i as u64 * 8, segment);
        }
        for (table, start, last) in [(DATA + 0x800, DATA + 0x820, 23), (DATA + 0x810, IDT, 0xfff)] {
            m.set(table, last << 48);
            m.set(table + 8, start);
        }
        for (vector, to) in [(13, at!(on_gp)), (0x40, at!(on_host))] {
            m.handle(vector, to)
        }
        m
    }
    /// What the guest's counter may say, if it was read between two looks at the host's. It has been 0 while somebody made the
    /// machine.
    fn between(&self, before: u64, after: u64) -> RangeInclusive<u64> {
        let [begins, made] = self.made;
        before.saturating_sub(made.ticks)..=after - begins.ticks
    }
    fn handle(&self, vector: u64, to: u64) {
        let low = (to & 0xffff) | 8 << 16 | 0x8e << 40 | (to >> 16 & 0xffff) << 48;
        self.set(IDT + vector * 16, low);
        self.set(IDT + vector * 16 + 8, to >> 32);
    }
    fn bytes(&self, at: u64, len: u64) -> carrick_wire::Racy<'_> {
        self.kvm.ram().bytes(Gpa(at), len).unwrap()
    }
    fn set(&self, at: u64, word: u64) {
        self.bytes(at, 8).write(0, &word).unwrap();
    }
    fn get(&self, at: u64) -> u64 {
        self.bytes(at, 8).read(0).unwrap()
    }
    fn entry(&self, program: u64) -> EntryState {
        let register = |register, value| RegisterValue {
            register,
            _pad: 0,
            value,
        };
        EntryState {
            pc: program,
            record: DATA,
            registers: vec![
                register(0x20, 0x8005_0033), // CR0: paging, write protection, protected mode
                register(0x23, ROOT),
                register(0x24, 0x20), // CR4: the long form of page tables
                register(0xc000_0080, 0x500), // EFER: 64-bit mode
            ],
        }
    }
    /// For a machine with one CPU, on this thread.
    fn bind(&self, program: u64) -> (KvmCpu, Sealed) {
        let (roster, mut seats) = Roster::new(self.cpus);
        let entry = self.entry(program);
        let cpu = self.kvm.bind(seats.pop().unwrap(), &entry).unwrap();
        (cpu, roster.all_bound().unwrap())
    }
    /// Runs every CPU on a thread of its own while `f` runs here. Each kick is counted, and the
    /// last one ends it. The first unexpected stop is recorded and aborts `wait` at once.
    fn while_running(&self, program: u64, f: impl FnOnce(&Running<'_>)) {
        let (roster, seats) = Roster::new(self.cpus);
        let stops: Arc<Vec<AtomicU64>> = Arc::new(seats.iter().map(|_| 0.into()).collect());
        let over = Arc::new(AtomicBool::new(false));
        let failed: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let entry = self.entry(program);
        let (done, news) = channel::<()>();
        let cpus = self.cpus.get();
        for seat in seats {
            let (vm, roster, entry) = (self.kvm.clone(), roster.clone(), entry.clone());
            let (stops, over, done, failed) =
                (stops.clone(), over.clone(), done.clone(), failed.clone());
            let core = self
                .cores
                .and_then(|cores| cores.get(seat.id().0 as usize).copied());
            thread::spawn(move || {
                if let Some(core) = core {
                    core.stay()
                }
                let _done = done;
                let vm_kick = vm.clone();
                run_cpu(vm, roster, seat, &entry, &|cpu, stop| {
                    let id = cpu.seat().id();
                    if !matches!(stop, Stop::Kicked) {
                        failed
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get_or_insert_with(|| {
                                format!("CPU {} stopped unexpectedly: {stop:?}", id.0)
                            });
                        over.store(true, SeqCst);
                        for peer in 0..cpus {
                            vm_kick.kick(CpuId(peer));
                        }
                        return Next::Leave;
                    }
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
        let running = Running {
            stops: &stops,
            failed: &failed,
        };
        f(&running);
        if let Some(why) = failed.lock().unwrap_or_else(PoisonError::into_inner).take() {
            panic!("{why}");
        }
        over.store(true, SeqCst);
        (0..cpus).for_each(|cpu| self.kvm.kick(CpuId(cpu)));
        let end = news.recv_timeout(STUCK);
        if let Some(why) = failed.lock().unwrap_or_else(PoisonError::into_inner).take() {
            panic!("{why}");
        }
        assert_eq!(end, Err(std::sync::mpsc::RecvTimeoutError::Disconnected));
    }
}
struct Running<'a> {
    stops: &'a [AtomicU64],
    failed: &'a Mutex<Option<String>>,
}
impl Running<'_> {
    fn wait(&self, what: &str, so: impl Fn() -> bool) {
        let start = Instant::now();
        while !so() {
            if let Some(why) = self
                .failed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
            {
                panic!("{why}");
            }
            assert!(start.elapsed() < STUCK, "{what}");
            std::hint::spin_loop();
        }
    }
}
/// Looks until it is so. It fails if that never happens.
fn until(what: &str, so: impl Fn() -> bool) {
    let start = Instant::now();
    while !so() {
        assert!(start.elapsed() < STUCK, "{what}");
        std::hint::spin_loop();
    }
}
/// A different short time on each call, so that rounds don't fall into step with the guest.
fn pause(round: u64) {
    let ticks = round.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 50;
    let start = now();
    while now() - start < ticks {}
}
fn now() -> u64 {
    // SAFETY: always there on x86-64.
    unsafe {
        _mm_lfence();
        _rdtsc()
    }
}

#[test]
fn the_guest_rings_and_stops() {
    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(at!(halt_with_registers));
    let stop = cpu.run(&all);
    assert!(
        matches!(stop, Stop::Halted(HaltCode(0x0102_0304))),
        "{stop:?}"
    );
    let here = thread::current().id();
    assert_eq!(*m.rings.0.lock().unwrap(), [(CpuId(0), here); 3]);
    assert_eq!(m.kvm.exits(), 3 + 1, "each ring, and the end");
    let RegisterFile(registers) = cpu.registers().unwrap();
    let value = |name| registers.iter().find(|r| r.0 == name).unwrap().1;
    let some = ["RAX", "RCX", "RBX", "RSI", "RDI"].map(value);
    assert_eq!(some, [0x0102_0304, 0, 0x1122_3344_5566_7788, 0, DATA]);
}

/// Whoever reads the wreck finds each register under its own name.
#[test]
fn a_dead_cpu_shows_its_registers() {
    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(at!(fill_registers));
    let stop = cpu.run(&all);
    assert!(matches!(stop, Stop::Halted(HaltCode(1))), "{stop:?}");
    let before = now();
    let RegisterFile(mut registers) = cpu.registers().unwrap();
    let mut take = |name| {
        let at = registers.iter().position(|r| r.0 == name).expect(name);
        registers.remove(at).1
    };
    let (rip, tsc) = (take("RIP"), take("TSC"));
    assert!(m.between(before, now()).contains(&tsc), "TSC={tsc:#x}");
    let program = at!(fill_registers)..=at!(spin);
    assert!(program.contains(&rip), "RIP={rip:#x}");
    let wreck = Wreck {
        why: "it halted".to_owned(),
        crashes: Vec::new(),
        registers: vec![(CpuId(0), RegisterFile(registers))],
        stood: Vec::new(),
    };
    let want = format!(
        "it halted\ncpu 0 registers: RAX=0x1 RCX=0x2 RDX=0x3 RBX=0x4 RSP=0x5 RBP=0x6 RSI=0x7 RDI=0x8 \
         R8=0x9 R9=0xa R10=0xb R11=0xc R12=0xd R13=0xe R14=0xf R15=0x10 RFLAGS=0x3 CR0=0x80050033 \
         CR2=0x2222 CR3={ROOT:#x} CR4=0x20 EFER=0x500 FS_BASE=0xf5000 GS_BASE=0x65000 halted=0x0 \
         irr_64_to_95=0x0 isr_64_to_95=0x0"
    );
    assert_eq!(wreck.to_string(), want);
}

/// Is it asleep, does an interrupt wait for it, and is there one that it hasn't finished? Each look gives it twice the time to get there.
#[test]
fn a_dead_cpu_shows_its_interrupts() {
    let m = Machine::new(1);
    m.handle(0x40, at!(never_ends));
    let (mut cpu, all) = m.bind(at!(idle));
    let mut shows = |want: [u64; 3]| {
        let mut now = [0; 3];
        for n in 0..10 {
            thread::scope(|s| {
                s.spawn(|| {
                    until("the CPU never came up", || m.get(DATA + 0x200) == 1);
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "a CPU that goes to sleep tells nobody, and only a kick lets us look"
                    )]
                    thread::sleep(Duration::from_millis(1 << n));
                    m.kvm.kick(CpuId(0))
                });
                let stop = cpu.run(&all);
                assert!(matches!(stop, Stop::Kicked), "{stop:?}");
            });
            let RegisterFile(all) = cpu.registers().unwrap();
            now = ["halted", "irr_64_to_95", "isr_64_to_95"]
                .map(|name| all.iter().find(|r| r.0 == name).expect(name).1);
            if now == want {
                return;
            }
        }
        panic!("it never shows {want:?}, only {now:?}")
    };
    shows([1, 0, 0]);
    m.kvm.interrupt(CpuId(0));
    shows([1, 0, 1]);
    // It has to wait for the first one.
    m.kvm.interrupt(CpuId(0));
    shows([1, 1, 1]);
}

/// It dies of a fault that nobody handles. That is the one death that leaves no crash record, so whoever reads the
/// wreck looks at these numbers.
#[test]
fn a_cpu_that_shuts_down_shows_its_own_registers_or_none() {
    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(at!(fill_registers));
    let stop = cpu.run(&all);
    assert!(matches!(stop, Stop::Halted(HaltCode(1))), "{stop:?}");
    // The faults change three of these.
    let without = |RegisterFile(all): RegisterFile| -> Vec<_> {
        let changes = ["RIP", "RFLAGS", "CR2", "TSC"];
        (all.into_iter().filter(|(name, _)| !changes.contains(name))).collect()
    };
    let filled = without(cpu.registers().unwrap());
    let stop = cpu.run(&all);
    let Stop::Broken(BackendFault(why)) = stop else {
        panic!("{stop:?}")
    };
    match cpu.registers() {
        Ok(now) => assert_eq!((&why[..], without(now)), ("Shutdown", filled)),
        Err(CpuError(lost)) => assert_eq!(why, format!("Shutdown, and {lost}")),
    }
}

#[test]
fn a_kick_before_entry_runs_nothing() {
    let m = Machine::new(1);
    m.kvm.kick(CpuId(0));
    let (mut cpu, all) = m.bind(at!(spin));
    assert!(matches!(cpu.run(&all), Stop::Kicked), "before `bind`");
    for _ in 0..3 {
        // Two merge, and none is left over.
        m.kvm.kick(CpuId(0));
        m.kvm.kick(CpuId(0));
        assert!(matches!(cpu.run(&all), Stop::Kicked), "before `run`");
        assert_eq!(m.get(DATA), 0, "the guest ran");
    }
    // Without a kick it does run, and stays in until the next one.
    thread::scope(|s| {
        s.spawn(|| {
            until("the guest never ran", || m.get(DATA) > 1000);
            m.kvm.kick(CpuId(0));
        });
        assert!(matches!(cpu.run(&all), Stop::Kicked));
    });
    assert!(m.get(DATA) > 1000);
}

/// Kicks every CPU at odd moments, and waits for each kick to arrive before the next.
fn no_kick_is_lost(program: u64) {
    let m = Machine::new(4);
    m.while_running(program, |run| {
        for round in 1..=2000 {
            for (cpu, stops) in run.stops.iter().enumerate() {
                pause(round * 4 + cpu as u64);
                let before = stops.load(SeqCst);
                m.kvm.kick(CpuId(cpu as u32));
                run.wait("a kick was lost", || stops.load(SeqCst) > before);
            }
        }
    });
}
#[test]
fn a_cpu_failure_is_reported_before_a_lost_kick() {
    let m = Machine::new(1);
    let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        m.while_running(at!(halt_with_registers), |run| {
            run.wait("a kick was lost", || false);
        });
    }))
    .expect_err("halting guest must abort wait with its stop reason");
    let msg = err
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| err.downcast_ref::<&str>().copied())
        .expect("panic message should be text");
    assert!(
        msg.contains("CPU 0 stopped unexpectedly")
            && msg.contains(&format!("{:?}", Stop::Halted(HaltCode(0x0102_0304)))),
        "expected first failure, got: {msg}"
    );
    assert!(
        !msg.contains("a kick was lost"),
        "hid first failure behind lost kick: {msg}"
    );
}
#[test]
fn no_kick_is_lost_while_the_guest_works() {
    no_kick_is_lost(at!(spin));
}
#[test]
fn no_kick_is_lost_while_the_guest_rings() {
    no_kick_is_lost(at!(ring));
}
#[test]
fn no_kick_is_lost_while_the_guest_sleeps() {
    no_kick_is_lost(at!(idle));
}

#[test]
fn an_interrupt_wakes_a_sleeping_cpu() {
    let m = Machine::new(4);
    // Too early: nobody is there to take it, and that is no error.
    m.kvm.interrupt(CpuId(0));
    m.while_running(at!(idle), |run| {
        let word = |cpu: usize| DATA + cpu as u64 * 8;
        for cpu in 0..run.stops.len() {
            run.wait("a CPU never came up", || m.get(word(cpu) + 0x200) == 1);
        }
        for round in 1..=2000 {
            for cpu in 0..run.stops.len() {
                pause(round * 4 + cpu as u64);
                let before: Vec<u64> = (0..run.stops.len()).map(|i| m.get(word(i))).collect();
                m.kvm.interrupt(CpuId(cpu as u32));
                run.wait("an interrupt was lost", || m.get(word(cpu)) > before[cpu]);
                for (other, &was) in before.iter().enumerate() {
                    if other != cpu {
                        assert_eq!(
                            m.get(word(other)),
                            was,
                            "CPU {other} woke when CPU {cpu} was interrupted"
                        );
                    }
                }
            }
        }
        let all: u64 = run.stops.iter().map(|s| s.load(SeqCst)).sum();
        assert_eq!(all, 0, "it left for the host");
    });
}

fn handlers() -> Vec<(usize, i32)> {
    let one = |signal| {
        let mut now = MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: only reads the current one. The C library refuses the two signals that it keeps.
        unsafe {
            libc::sigaction(signal, std::ptr::null(), now.as_mut_ptr());
            let now = now.assume_init();
            (now.sa_sigaction, now.sa_flags)
        }
    };
    (1..=64).map(one).collect()
}
/// What this thread blocks, and what is waiting for it.
fn blocked_and_waiting() -> [Vec<i32>; 2] {
    // SAFETY: only reads.
    unsafe {
        let mut sets: [libc::sigset_t; 2] = zeroed();
        libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut sets[0]);
        libc::sigpending(&mut sets[1]);
        sets.map(|set| {
            (1..=64)
                .filter(|&s| libc::sigismember(&set, s) == 1)
                .collect()
        })
    }
}

/// The library must not take over a signal, nor change the thread that it was lent. This is the
/// only test here that installs a handler, because all of them share one table.
#[test]
fn no_signal_handler_is_installed() {
    static SEEN: AtomicU32 = AtomicU32::new(0);
    extern "C" fn count(_: i32) {
        SEEN.fetch_add(1, SeqCst);
    }
    let (theirs, blocked) = (libc::SIGUSR2, libc::SIGWINCH);
    // SAFETY: the handler only counts.
    unsafe {
        let mut action: libc::sigaction = zeroed();
        action.sa_sigaction = count as extern "C" fn(i32) as usize;
        libc::sigaction(theirs, &action, null_mut());
        // The embedder also has a signal blocked and waiting. It must not get into `KVM_RUN`.
        let mut set = zeroed();
        libc::sigaddset(&mut set, blocked);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, null_mut());
        libc::raise(blocked);
    }
    let before = (handlers(), blocked_and_waiting());
    assert_eq!(before.1, [[blocked], [blocked]]);

    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(at!(spin));
    // SAFETY: always allowed.
    let me = unsafe { libc::pthread_self() };
    thread::scope(|s| {
        s.spawn(|| {
            for n in 1..=100 {
                let before = m.get(DATA);
                until("the guest", || m.get(DATA) > before);
                // SAFETY: that thread waits for this one.
                unsafe { libc::pthread_kill(me, theirs) };
                until("the embedder's handler", || SEEN.load(SeqCst) >= n);
            }
            m.kvm.kick(CpuId(0));
        });
        assert!(matches!(cpu.run(&all), Stop::Kicked));
    });
    // Its own signals got through while the guest ran, and didn't look like a kick.
    assert_eq!(SEEN.load(SeqCst), 100);
    assert_eq!(handlers(), before.0);
    // A kick that nobody took must not reach the thread once the CPU is gone. It would end this
    // process, and so would one sent now.
    m.kvm.kick(CpuId(0));
    drop(cpu);
    m.kvm.kick(CpuId(0));
    assert_eq!((handlers(), blocked_and_waiting()), before);
}

/// 2 MiB with a function at the start, which returns 0x1234, and `word` at 0x1000.
fn image(word: u64) -> (ImageFile, File) {
    static MADE: AtomicU32 = AtomicU32::new(0);
    let name = [std::process::id(), MADE.fetch_add(1, SeqCst)].map(|n| n.to_string());
    let path = std::env::temp_dir().join(format!("carrick-kvm-{}", name.join("-")));
    let mut bytes = vec![0; BLOCK as usize];
    bytes[..6].copy_from_slice(&[0xb8, 0x34, 0x12, 0, 0, 0xc3]);
    bytes[0x1000..0x1008].copy_from_slice(bytes_of(&word));
    let mut open = File::options();
    let open = open.read(true).write(true).create_new(true);
    let mut file = open.open(&path).unwrap();
    file.write_all(&bytes).unwrap();
    std::fs::remove_file(&path).unwrap();
    (ImageFile::open(&file).unwrap(), file)
}

#[test]
fn an_image_can_be_read_and_run_but_not_written() {
    let m = Machine::new(1);
    let (first, _) = image(1);
    let (second, file) = image(0x5555_6666_7777_8888);
    assert_eq!(m.kvm.map_image(first).unwrap(), m.facts.images_base);
    let at = m.kvm.map_image(second).unwrap();
    assert_eq!(at.0, m.facts.images_base.0 + BLOCK);

    m.set(DATA, at.0);
    let (mut cpu, all) = m.bind(at!(use_image));
    let Stop::Broken(BackendFault(why)) = cpu.run(&all) else {
        panic!("the write was let through")
    };
    let place = format!("{:#x}", at.0 + 0x1000);
    let says = why.contains("wrote") && why.contains(&place);
    assert!(says, "nobody says that it was a write: {why}");
    assert_eq!(m.get(DATA + 8), 0x5555_6666_7777_8888, "read");
    assert_eq!(m.get(DATA + 16), 0x1234, "run");
    assert_eq!(m.get(DATA + 24), 0, "it went on after the write");
    let mut now = [0; 8];
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut now, 0x1000).unwrap();
    let now: Option<u64> = Cursor::new(&now).take();
    assert_eq!(now, Some(0x5555_6666_7777_8888), "the file");
}

/// Nobody may do that. If somebody does, the machine ends, and says what may be the reason. This process goes on, though a
/// read of its own there would end it.
#[test]
fn an_image_that_was_cut_short_breaks_only_its_machine() {
    let m = Machine::new(1);
    let (image, file) = image(1);
    m.set(DATA, m.kvm.map_image(image).unwrap().0);
    file.set_len(0).unwrap();
    let (mut cpu, all) = m.bind(at!(use_image));
    let Stop::Broken(BackendFault(why)) = cpu.run(&all) else {
        panic!("it goes on")
    };
    assert!(
        why.contains("an image was cut short"),
        "nobody says why: {why}"
    );
}

/// The host's counter has been running for longer. A later machine begins at 0 too, whatever the first one's says by then.
#[test]
fn a_counter_begins_with_its_machine() {
    for _ in 0..2 {
        let m = Machine::new(1);
        let (mut cpu, all) = m.bind(at!(read_clock));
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
        let says = m.facts.wall;
        assert!(
            may.contains(&says),
            "the wall clock said {says:?} when the counter was 0, and not one of {may:?}"
        );
    }
}
/// From now on Linux refuses this thread each `ioctl` with this request, as a KVM does that doesn't know it. A filter is for the thread
/// that asks for it, and for good: seccomp(2).
fn is_refused(request: u32) {
    // `struct seccomp_data` has the call's number at 0, and its second argument at 24. A jump goes over so many.
    const CALL: u32 = 0;
    const REQUEST: u32 = 24;
    let step = |code: u32, over: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: over,
        k,
    };
    let load = |from| step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, from);
    let or_over = |over, is| step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, over, is);
    let ends = |answer| step(libc::BPF_RET | libc::BPF_K, 0, answer);
    let mut steps = [
        load(CALL),
        or_over(3, libc::SYS_ioctl as u32),
        load(REQUEST),
        or_over(1, request),
        ends(libc::SECCOMP_RET_ERRNO | libc::ENXIO as u32),
        ends(libc::SECCOMP_RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: steps.len() as u16,
        filter: steps.as_mut_ptr(),
    };
    // SAFETY: Linux copies the filter during the second call. Neither changes any memory.
    let done = unsafe {
        [
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const filter,
            ),
        ]
    };
    assert_eq!(done, [0; 2], "{}", std::io::Error::last_os_error());
}
/// Then its CPUs wouldn't agree about the time. So there is none, and whoever wanted one hears why.
#[test]
fn a_host_that_refuses_the_beginning_gets_no_cpu() {
    /// `KVM_SET_DEVICE_ATTR`.
    const SETS_AN_ATTRIBUTE: u32 = 0x4018_aee1;
    let m = Machine::new(2);
    let (_roster, seats) = Roster::new(m.cpus);
    let entry = m.entry(at!(read_clock));
    let refused = || {
        is_refused(SETS_AN_ATTRIBUTE);
        for seat in seats {
            let id = seat.id();
            let why = m.kvm.bind(seat, &entry).err();
            let Some(CpuError(why)) = why else {
                panic!("{id:?}: a CPU whose counter begins anywhere")
            };
            let why = why.to_string();
            assert!(
                why.contains("KVM can't say when a CPU's counter begins"),
                "{id:?}: {why}"
            )
        }
    };
    thread::scope(|scope| scope.spawn(refused).join()).unwrap_or_else(|why| resume_unwind(why))
}
/// One of the host's CPUs.
#[derive(Clone, Copy, Debug)]
struct Core(usize);
impl Core {
    /// Those that this thread may use.
    fn all() -> Vec<Core> {
        // SAFETY: Linux fills in the set, and it's as long as it says.
        let set = unsafe {
            let mut set: libc::cpu_set_t = zeroed();
            assert_eq!(libc::sched_getaffinity(0, size_of_val(&set), &mut set), 0);
            set
        };
        // SAFETY: each number is within the set.
        let may = |core: &usize| unsafe { libc::CPU_ISSET(*core, &set) };
        let all = 0..libc::CPU_SETSIZE as usize;
        all.filter(may).map(Core).collect()
    }
    /// This thread runs nowhere else from now on.
    fn stay(self) {
        // SAFETY: a set with one of the numbers that Linux gave, and it's as long as it says.
        let set = unsafe {
            let mut set: libc::cpu_set_t = zeroed();
            libc::CPU_SET(self.0, &mut set);
            libc::sched_setaffinity(0, size_of_val(&set), &set)
        };
        assert_eq!(set, 0, "{self:?}: {}", std::io::Error::last_os_error());
    }
}
/// What two CPUs saw that read the counter by turns.
#[derive(Debug)]
#[expect(dead_code, reason = "for whoever reads the failure")]
struct Turns {
    turns: u64,
    latest: u64,
    /// How often the counter said less than the other CPU had just read.
    backwards: u64,
    /// By how many ticks, at most.
    furthest: u64,
}
impl Turns {
    const ENOUGH: u64 = 10_000;
    fn from_words(words: [u64; 4]) -> Turns {
        let [turns, latest, backwards, furthest] = words;
        Turns {
            turns,
            latest,
            backwards,
            furthest,
        }
    }
    fn of_guests(cores: Option<[Core; 2]>) -> Turns {
        let mut m = Machine::new(2);
        m.cores = cores;
        m.while_running(at!(take_turns), |all| {
            all.wait("the CPUs' turns", || m.get(DATA) >= Turns::ENOUGH);
        });
        Turns::from_words([0, 8, 16, 24].map(|at| m.get(DATA + at)))
    }
    /// What `take_turns` does, without a machine.
    fn of_the_host(cores: Option<[Core; 2]>) -> Turns {
        let words = [const { AtomicU64::new(0) }; 4];
        let [turns, latest, backwards, furthest] = &words;
        thread::scope(|all| {
            for mine in 0..2 {
                all.spawn(move || {
                    if let Some(cores) = cores {
                        cores[mine as usize].stay()
                    }
                    for turn in (mine..Turns::ENOUGH).step_by(2) {
                        until("the other's turn", || turns.load(SeqCst) == turn);
                        let now = now();
                        let before = latest.swap(now, SeqCst);
                        if now < before {
                            backwards.fetch_add(1, SeqCst);
                            furthest.fetch_max(before - now, SeqCst);
                        }
                        turns.store(turn + 1, SeqCst);
                    }
                });
            }
        });
        Turns::from_words(words.map(AtomicU64::into_inner))
    }
}
/// They take turns, and each reads the counter after the other has. A turn takes longer than a hundred ticks, so a difference as small as
/// that doesn't show. First they run wherever the host lets them, and then each of its CPUs has turns with the next one. A
/// failure says what the host sees in the same place without a machine: if time goes back there too, it's not our doing (#5028).
#[test]
fn two_cpus_never_see_time_go_back() {
    let cores = Core::all();
    let mut wrong = String::new();
    for place in [None]
        .into_iter()
        .chain(cores.array_windows().copied().map(Some))
    {
        let ours = Turns::of_guests(place);
        if ours.backwards > 0 {
            let host = Turns::of_the_host(place);
            wrong += &format!("\non {place:?}\n  the guest: {ours:?}\n  the host: {host:?}");
        }
    }
    assert!(wrong.is_empty(), "time went back{wrong}");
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

#[test]
fn the_guest_sees_the_pinned_cpu() {
    let m = Machine::new(1);
    let asked: [(u32, u32); 8] = [
        (0, 0),
        (1, 0),
        (7, 0),
        (7, 1),
        (0x14, 0),
        (0x4000_0000, 0),
        (0x4000_0001, 0),
        (0x8000_0001, 0),
    ];
    let place = |i: usize| DATA + i as u64 * 24;
    for (i, (function, index)) in asked.into_iter().enumerate() {
        m.set(place(i), function as u64 | (index as u64) << 32);
    }
    m.set(place(asked.len()), u64::MAX);
    let (mut cpu, all) = m.bind(at!(read_cpuid));
    assert!(matches!(cpu.run(&all), Stop::Halted(_)));
    let got: [[u32; 4]; 8] = std::array::from_fn(|i| {
        let (ab, cd) = (m.get(place(i) + 8), m.get(place(i) + 16));
        [ab as u32, (ab >> 32) as u32, cd as u32, (cd >> 32) as u32]
    });
    assert_eq!(got[0], [0x16, 0x756e_6547, 0x6c65_746e, 0x4965_6e69]);
    // All but AES and PCLMULQDQ, which not every host has, and OSXSAVE, which is off so far. The
    // bit for "there is a hypervisor" is off.
    assert_eq!(got[1][2] & !(1 << 1 | 1 << 25), 0x35f8_3201 & !(1 << 27));
    // And UMIP, exactly if this host's KVM has it to show.
    let shown = kvm_ioctls::Kvm::new()
        .and_then(|kvm| kvm.get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES))
        .unwrap();
    let mut leaves = shown.as_slice().iter();
    let leaf = leaves.find(|leaf| (leaf.function, leaf.index) == (7, 0));
    let umip = leaf.map_or(0, |leaf| leaf.ecx) & 1 << 2;
    assert_eq!(got[2], [0, 0x0010_01a9, umip, 0]);
    assert_eq!((got[3], got[4]), ([0; 4], [0; 4]));
    assert_eq!(got[5], [0x4000_0001, 0x4b4d_564b, 0x564b_4d56, 0x4d]);
    let flushes = m.facts.platform[0] == FLUSHES_PARKED;
    assert_eq!(got[6], [if flushes { 0x220 } else { 0 }, 0, 0, 0]);
    assert_eq!(got[7], [0, 0, 0x21, 0x2410_0800]);
}

/// Puts the calling thread on one core.
fn pin() {
    // SAFETY: plain masks of this thread.
    unsafe {
        let size = size_of::<libc::cpu_set_t>();
        let (mut may, mut one): (libc::cpu_set_t, libc::cpu_set_t) = (zeroed(), zeroed());
        assert_eq!(libc::sched_getaffinity(0, size, &mut may), 0);
        let mut cores = 0..libc::CPU_SETSIZE as usize;
        libc::CPU_SET(
            cores.rfind(|&c| libc::CPU_ISSET(c, &may)).unwrap(),
            &mut one,
        );
        assert_eq!(libc::sched_setaffinity(0, size, &one), 0);
    }
}

#[test]
fn kvm_says_when_it_has_parked_a_cpu() {
    let m = Machine::new(1);
    assert_eq!(m.facts.platform[1..], [0; 3]);
    if m.facts.platform[0] & FLUSHES_PARKED == 0 {
        return println!("this host's KVM doesn't flush a parked CPU, and we say so");
    }
    let (host, _) = m.kvm.ram().mapping();
    // SAFETY: inside RAM, aligned to 64 bytes, and made of atomics.
    let record: &StealTime = unsafe { host.add((DATA - CODE) as usize + 64).cast().as_ref() };
    let over = AtomicBool::new(false);
    thread::scope(|s| {
        // The CPU shares its core with a thread that never sleeps.
        s.spawn(|| {
            pin();
            while !over.load(SeqCst) {
                std::hint::spin_loop();
            }
        });
        s.spawn(|| {
            pin();
            let (mut cpu, all) = m.bind(at!(report_steal));
            assert!(matches!(cpu.run(&all), Stop::Kicked));
        });
        let parked = || record.parked.load(SeqCst);
        let ask = StealTime::PARKED | StealTime::FLUSH;
        let mut asked = 0;
        let start = Instant::now();
        while asked < 20 && start.elapsed() < STUCK {
            if record.flush_if_parked() {
                asked += 1;
                until("KVM never took our mark back", || parked() != ask);
            }
        }
        over.store(true, SeqCst);
        m.kvm.kick(CpuId(0));
        assert_eq!(asked, 20, "the CPU was never parked");
    });
    assert!(record.steal.load(SeqCst) > 0);
}

#[test]
fn what_cannot_work_is_refused_at_once() {
    let error = |cfg: &VmConfig, signal| create(cfg, signal).err();
    let one = config(1);
    for signal in [0, 32, libc::SIGRTMIN(), 65, libc::SIGKILL, libc::SIGSTOP] {
        let Some(CreateError::Host(why)) = error(&one, signal) else {
            panic!("signal {signal} was accepted")
        };
        assert_eq!(why.kind(), ErrorKind::InvalidInput);
    }
    let m = Machine::new(1);

    // Out-of-range CPU ids must panic before touching anything.
    for (name, call) in [
        (
            "kick",
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.kvm.kick(CpuId(99)))),
        ),
        (
            "interrupt",
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.kvm.interrupt(CpuId(99)))),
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
    let (_, mut bigger) = Roster::new(CpuCount::new(2).unwrap());
    let bad_seat = bigger.pop().unwrap();
    assert!(matches!(
        m.kvm.bind(bad_seat, &m.entry(at!(spin))),
        Err(CpuError(_))
    ));

    // A register that only another CPU's leaf knows.
    let mut entry = m.entry(at!(spin));
    entry.registers[0].register = 0x7777;
    let (_, mut seats) = Roster::new(m.cpus);
    let Err(CpuError(why)) = m.kvm.bind(seats.pop().unwrap(), &entry) else {
        panic!("it was accepted")
    };
    assert!(why.to_string().contains("0x7777"), "{why}");
}

/// The kernel sees 512 GiB, however much more this CPU could address.
#[test]
fn more_than_the_window_is_refused() {
    let with = |ram| create(&VmConfig { ram, ..config(1) }, SIGNAL);
    let most = |ram| match with(ram).err() {
        Some(CreateError::TooMuch { most }) => most,
        other => panic!("{ram:#x} bytes: {other:?}"),
    };
    let all = most(1 << 52);
    assert!(all >= 32 << 30, "{all:#x}");
    assert_eq!(most(all + BLOCK), all);
    let (kvm, facts) = with(all).unwrap();
    assert_eq!((facts.max_ram, kvm.ram().len()), (all, all));
    let end = facts.images_base.0 + facts.images_len;
    assert!(end <= REACH, "images end at {end:#x}");
}

/// Rust itself has a handler for this one, to tell of a stack that overflows. A signal that is ignored is as
/// good as any other.
#[test]
fn a_kick_signal_that_is_in_use_is_refused() {
    let has = |signal: i32| handlers()[signal as usize - 1].0;
    let used = libc::SIGSEGV;
    assert!(![libc::SIG_DFL, libc::SIG_IGN].contains(&has(used)));
    let why = create(&config(1), used).err();
    assert!(
        matches!(why, Some(CreateError::SignalInUse(signal)) if signal == used),
        "somebody handles it: {why:?}"
    );

    // Linux ignores the first one unless somebody says otherwise: signal(7). And Rust ignores the second.
    for (signal, how) in [
        (libc::SIGURG, libc::SIG_DFL),
        (libc::SIGPIPE, libc::SIG_IGN),
    ] {
        assert_eq!(has(signal), how);
        let why = create(&config(1), signal).err();
        assert!(why.is_none(), "nobody handles it: {why:?}");
        let m = Machine::with_signal(1, signal);
        m.while_running(at!(spin), |run| {
            for round in 1..=2000 {
                pause(round * 4);
                let before = run.stops[0].load(SeqCst);
                m.kvm.kick(CpuId(0));
                run.wait("a kick was lost", || run.stops[0].load(SeqCst) > before);
            }
        });
    }
}

#[test]
fn a_leaked_cpu_does_not_kick_a_later_thread() {
    for _ in 0..32 {
        let m = Arc::new(Machine::new(1));
        let m2 = m.clone();
        thread::spawn(move || {
            let (cpu, _) = m2.bind(at!(spin));
            std::mem::forget(cpu);
        })
        .join()
        .unwrap();
        // Start a fresh thread likely to reuse the exited thread's pthread_t, and kick the leaked
        // CPU while that thread is alive. Without the thread-exit guard, SIGUSR1 kills the process.
        let done = Arc::new(AtomicBool::new(false));
        let done2 = done.clone();
        let handle = thread::spawn(move || {
            while !done2.load(SeqCst) {
                std::hint::spin_loop();
            }
        });
        for _ in 0..16 {
            m.kvm.kick(CpuId(0));
        }
        done.store(true, SeqCst);
        handle.join().unwrap();
    }
}

#[test]
fn kicking_while_cpu_exits_never_kills_process() {
    for _ in 0..64 {
        let m = Arc::new(Machine::new(1));
        let stop = Arc::new(AtomicBool::new(false));
        let (mk, sk) = (m.clone(), stop.clone());
        let kicker = thread::spawn(move || {
            while !sk.load(SeqCst) {
                mk.kvm.kick(CpuId(0));
            }
        });
        let mb = m.clone();
        thread::spawn(move || {
            let (cpu, _) = mb.bind(at!(spin));
            drop(cpu);
        })
        .join()
        .unwrap();
        stop.store(true, SeqCst);
        kicker.join().unwrap();
    }
}

#[test]
fn two_cpus_cannot_share_one_thread() {
    let before = blocked_and_waiting();
    let m = Machine::new(2);
    let (_, mut seats) = Roster::new(m.cpus);
    let second = seats.pop().unwrap();
    let first = seats.pop().unwrap();
    let cpu0 = m.kvm.bind(first, &m.entry(at!(spin))).unwrap();
    let Err(CpuError(why)) = m.kvm.bind(second, &m.entry(at!(spin))) else {
        panic!("second CPU was allowed on the same thread");
    };
    assert_eq!(why.kind(), ErrorKind::AlreadyExists, "{why}");
    assert!(
        blocked_and_waiting()[0].contains(&SIGNAL),
        "refused bind unblocked CPU 0's kick signal"
    );
    // Dropping CPU 0 restores the thread's original signal mask.
    drop(cpu0);
    m.kvm.kick(CpuId(0));
    assert_eq!(blocked_and_waiting(), before);
}

#[test]
fn a_guest_cannot_read_hidden_kvm_registers() {
    let kvm = kvm_ioctls::Kvm::new().unwrap();
    if kvm.check_extension_raw(kvm_bindings::KVM_CAP_ENFORCE_PV_FEATURE_CPUID.into()) <= 0 {
        return println!("this host lacks KVM_CAP_ENFORCE_PV_FEATURE_CPUID");
    }
    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(at!(read_hidden_msr));
    assert!(matches!(cpu.run(&all), Stop::Halted(_)));
    assert_eq!(
        m.get(DATA),
        1,
        "hidden KVM MSR 0x4b564d01 did not raise #GP"
    );
}

#[test]
fn the_vcpu_closes_before_the_vm_drops() {
    if std::env::var_os("CARRICK_DROP_ORDER_CHILD").is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .env("CARRICK_DROP_ORDER_CHILD", "1")
            .args([
                "--exact",
                "the_vcpu_closes_before_the_vm_drops",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "child failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    struct CheckBell {
        ram: Arc<AtomicU64>,
        saw_vcpu: Arc<AtomicBool>,
        ram_mapped: Arc<AtomicBool>,
    }
    impl Bell for CheckBell {
        fn ring(&self, _: CpuId) {}
    }
    impl Drop for CheckBell {
        fn drop(&mut self) {
            let vcpu = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
                .any(|target| target.to_string_lossy().contains("kvm-vcpu"));
            self.saw_vcpu.store(vcpu, SeqCst);
            let at = self.ram.load(SeqCst) as *mut libc::c_void;
            // SAFETY: without MS_INVALIDATE it changes nothing, and fails once unmapped.
            let mapped = unsafe { libc::msync(at, 1, libc::MS_ASYNC) };
            self.ram_mapped.store(mapped == 0, SeqCst);
        }
    }
    let saw_vcpu = Arc::new(AtomicBool::new(false));
    let ram_mapped = Arc::new(AtomicBool::new(false));
    let ram_at = Arc::new(AtomicU64::new(0));
    let bell: Arc<dyn Bell> = Arc::new(CheckBell {
        ram: ram_at.clone(),
        saw_vcpu: saw_vcpu.clone(),
        ram_mapped: ram_mapped.clone(),
    });
    let own = KvmOptions {
        kick_signal: SIGNAL,
    };
    let (kvm, _) = Kvm::create(&config(1), own, bell).unwrap();
    ram_at.store(kvm.ram().mapping().0.as_ptr() as u64, SeqCst);
    let kvm = Arc::new(kvm);
    let (roster, mut seats) = Roster::new(config(1).cpus);
    let register = |register, value| RegisterValue {
        register,
        _pad: 0,
        value,
    };
    let entry = EntryState {
        pc: RAM_BASE.0,
        record: DATA,
        registers: vec![
            register(0x20, 0x8005_0033),
            register(0x23, ROOT),
            register(0x24, 0x20),
            register(0xc000_0080, 0x500),
        ],
    };
    let cpu = kvm.bind(seats.pop().unwrap(), &entry).unwrap();
    let _ = roster;
    // Drop the test's Arc<Kvm> so `cpu` holds the last reference.
    drop(kvm);
    drop(cpu);
    assert!(
        !saw_vcpu.load(SeqCst),
        "kvm-vcpu was still open when Kvm dropped"
    );
    assert!(
        !ram_mapped.load(SeqCst),
        "GuestRam was still mapped when Bell dropped"
    );
}

/// What KVM says that it has set, for each CPU of the machine that this process has now.
fn offsets() -> String {
    let mine = format!("{}-", std::process::id());
    let mut said = Vec::new();
    for vm in std::fs::read_dir("/sys/kernel/debug/kvm")
        .into_iter()
        .flatten()
        .flatten()
    {
        if !vm.file_name().to_string_lossy().starts_with(&mine) {
            continue;
        }
        for cpu in std::fs::read_dir(vm.path()).into_iter().flatten().flatten() {
            if cpu.file_name().to_string_lossy().starts_with("vcpu") {
                let read = |name| {
                    std::fs::read_to_string(cpu.path().join(name))
                        .unwrap_or_default()
                        .trim()
                        .to_owned()
                };
                said.push(format!(
                    "{}={}*{}",
                    cpu.file_name().to_string_lossy(),
                    read("tsc-offset"),
                    read("tsc-scaling-ratio")
                ));
            }
        }
    }
    said.sort();
    said.join(" ")
}
fn show(who: &str, round: usize, place: Option<[Core; 2]>, w: [u64; 6], more: &str) {
    let [turns, _, back, furthest, to0, to1] = w;
    let (to0, to1) = (to0 as i64, to1 as i64);
    let place = place.map_or("free".into(), |[a, b]| format!("{}-{}", a.0, b.0));
    println!(
        "PROBE {who} round={round} place={place} turns={turns} back={back} furthest={furthest} min_to_first={to0} min_to_second={to1} second_ahead_by={} {more}",
        (to1 - to0) / 2
    );
}
#[test]
#[ignore = "a probe"]
fn probe_5028() {
    const MANY: u64 = 100_000;
    let cores = Core::all();
    let mut places = vec![None];
    for (i, a) in cores.iter().enumerate() {
        for b in &cores[i + 1..] {
            places.push(Some([*a, *b]));
        }
    }
    for round in 0..10 {
        for place in places.iter().copied() {
            let w = [const { AtomicU64::new(0) }; 6];
            w[4].store(i64::MAX as u64, SeqCst);
            w[5].store(i64::MAX as u64, SeqCst);
            thread::scope(|all| {
                for mine in 0..2u64 {
                    let w = &w;
                    all.spawn(move || {
                        if let Some(p) = place {
                            p[mine as usize].stay()
                        }
                        for turn in (mine..MANY).step_by(2) {
                            until("turn", || w[0].load(SeqCst) == turn);
                            let now = now();
                            let before = w[1].swap(now, SeqCst);
                            if now < before {
                                w[2].fetch_add(1, SeqCst);
                                w[3].fetch_max(before - now, SeqCst);
                            }
                            let step = now.wrapping_sub(before) as i64;
                            let least = &w[4 + mine as usize];
                            if turn > 0 && step < least.load(SeqCst) as i64 {
                                least.store(step as u64, SeqCst)
                            }
                            w[0].store(turn + 1, SeqCst);
                        }
                    });
                }
            });
            show("host ", round, place, w.map(AtomicU64::into_inner), "");
            let mut m = Machine::new(2);
            m.cores = place;
            m.set(DATA + 32, i64::MAX as u64);
            m.set(DATA + 40, i64::MAX as u64);
            let mut said = [String::new(), String::new()];
            m.while_running(at!(take_turns), |all| {
                all.wait("first", || m.get(DATA) >= 10);
                said[0] = offsets();
                all.wait("turns", || m.get(DATA) >= MANY);
                said[1] = offsets();
            });
            let more = if said[0] == said[1] {
                said[0].clone()
            } else {
                said.join(" THEN ")
            };
            show(
                "guest",
                round,
                place,
                [0, 8, 16, 24, 32, 40].map(|at| m.get(DATA + at)),
                &more,
            );
        }
    }
}
