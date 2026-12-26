//! What a row needs around the engine: memory with the guest in it, a thread for each CPU, and somebody who watches them.
use crate::{BLOB, at};
use carrick_machine::{Counter, CpuCount, CpuId, GuestRam, HostTicks, Images};
use carrick_soft::budget::TranslationBudget;
use carrick_soft_arm64::{
    Gpr, Immediate16, OperandRegister,
    cpu::Cpu,
    dispatch::Stop,
    exception::Syndrome,
    handler::Event,
    memory::Shared,
    state::{
        CounterSource, CpuState, ExceptionLevel, ProgramCounter, RegisterValue, Sctlr, StackSelect,
        SystemValue, VirtualAddress,
    },
};
use carrick_wire::{Gpa, Racy};
use std::{
    arch::asm,
    fmt::Write as _,
    hint,
    ptr::NonNull,
    sync::{
        Arc, Barrier,
        atomic::{
            AtomicU64,
            Ordering::{Relaxed, SeqCst},
        },
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant},
};

/// Whoever hasn't finished a round for this long never will. A round takes microseconds, and beside a load some
/// milliseconds.
const STUCK: Duration = Duration::from_secs(10);
/// No row takes nearly as long.
pub const LIMIT: Duration = Duration::from_secs(120);
/// So many blocks a CPU runs before it says how far it is.
const PART: u64 = 4096;

pub const BASE: u64 = 0x4000_0000;
const RAM: u64 = 4 << 20;
const PAGE: u64 = 4096;
const TABLES: u64 = BASE + 3 * PAGE;
/// The page that everybody shares. The nodes of `stack` are in the next one.
pub const SH: u64 = BASE + 0x2_0000;
pub const NODES: u64 = SH + PAGE;
const CODE: u64 = BASE + 0x3_0000;
/// The page that comes and goes, and two frames for it. The guest finds the frames where they are, too.
pub const WINDOW: u64 = BASE + 0x3_4000;
const FRAMES: [u64; 2] = [BASE + 0x3_5000, BASE + 0x3_6000];

// Arm ARM D13.2: 4 KiB pages, 39 bits of address in each half, 40 bits of physical address, write-back everywhere.
const TCR: u64 = 0x62_bf10_3f10;
const MAIR: u64 = 0xff;
/// MMU, caches, `DC ZVA` and `CTR_EL0` at EL0, and `DC CVAU` at EL0.
const SCTLR: u64 = 1 | (1 << 2) | (1 << 12) | (1 << 14) | (1 << 15) | (1 << 26);

/// What a flush names.
#[derive(Clone, Copy, Debug)]
pub enum Flushed {
    Page = 1,
    Space,
    Everything,
}
/// What a program found in pages with the same places. All that it loaded and that their code answered goes into one sum
/// before the flush, and one after it. And what did its stores leave in each frame?
#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    sums: [u64; 2],
    stored: [Vec<u64>; 2],
}
/// So many pages apart are two that have the same places in every table of a CPU.
const SAME_PLACES: u64 = RAM;
/// How often a program goes round.
const ROUNDS: u64 = 3;

pub struct Machine {
    pub ram: Arc<GuestRam>,
    /// Where the guest sees its RAM.
    base: u64,
    pub counter: Counter,
}

/// How one CPU ended.
#[derive(Default)]
pub struct Said {
    pub rounds: u64,
    pub met: u64,
    pub wrong: u64,
    /// How often a page changed while the engine made a block from it.
    pub cut_short: u64,
}

fn host_ticks() -> HostTicks {
    let now;
    // SAFETY: Linux lets every program read it. The barrier keeps the read from moving before earlier work.
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) now, options(nostack)) };
    HostTicks(now)
}
/// A page that EL1 may write and run, and that every CPU shares.
fn leaf(at: u64) -> u64 {
    at | (1 << 10) | (0b11 << 8) | 0b11
}
/// In a page's entry: EL0 may use it too, and only one space has it.
const FOR_PROGRAMS: u64 = 1 << 6;
const NOT_GLOBAL: u64 = 1 << 11;
/// Runs a CPU from here to its next `hvc`.
fn go(cpu: &mut Cpu, entry: u64, el: ExceptionLevel) {
    cpu.state.pc = ProgramCounter(entry);
    cpu.state.pstate.el = el;
    cpu.state.pstate.sp = match el {
        ExceptionLevel::El0 => StackSelect::El0,
        ExceptionLevel::El1 => StackSelect::El1,
    };
    let (_, stop) = cpu.run(PART);
    assert!(matches!(stop, Stop::Event { .. }), "left with {stop:?}");
}
fn entry_of(at: u64) -> u64 {
    TABLES + 8 * ((at - BASE) / PAGE)
}

/// Gives this thread its own share of the host's CPUs, so that no two of a machine's CPUs are ever on the same one. If
/// there are fewer than `shares` it changes nothing.
///
/// The scheduler wouldn't see to it: beside a load it may leave both of them on one CPU for minutes. They never meet then.
pub fn stay_apart(share: usize, shares: usize) {
    // SAFETY: it's a list of bits, and none of them need be set.
    let [mut all, mut mine]: [libc::cpu_set_t; 2] = unsafe { std::mem::zeroed() };
    // SAFETY: 0 is this thread, and `all` is as long as we say.
    let got = unsafe { libc::sched_getaffinity(0, size_of_val(&all), &raw mut all) };
    assert_eq!(got, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: a set has a bit for each of these.
    let host = (0..libc::CPU_SETSIZE as usize).filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &all) });
    let host: Vec<usize> = host.collect();
    if host.len() < shares {
        return;
    }
    for &cpu in host.iter().skip(share).step_by(shares) {
        // SAFETY: as above.
        unsafe { libc::CPU_SET(cpu, &mut mine) };
    }
    // SAFETY: as for asking.
    let set = unsafe { libc::sched_setaffinity(0, size_of_val(&mine), &raw const mine) };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
}

impl Found {
    /// If each load, store and call went to the first frame before the flush, and to the second one after it.
    pub fn all_right(pages: u64) -> Self {
        Self {
            // A load and a call for each page in each round.
            sums: [1, 2].map(|answer| 2 * answer * pages * ROUNDS),
            stored: [1, 2].map(|time| vec![time; pages as usize]),
        }
    }
}
impl Machine {
    /// For the engine.
    pub fn new() -> Machine {
        Machine::with(|_| BASE)
    }
    /// For the host's own CPU, which finds the RAM where this process has it.
    pub fn native() -> Machine {
        Machine::with(|ram| ram.mapping().0.as_ptr().addr() as u64)
    }
    /// The guest's code, its page tables, and the 64 functions that `rewrite` chooses from.
    fn with(base: impl FnOnce(&GuestRam) -> u64) -> Machine {
        unsafe extern "C" {
            static guest_start: u8;
        }
        let ram = Arc::new(GuestRam::new(Gpa(BASE), RAM).unwrap());
        let base = base(&ram);
        let machine = Machine {
            ram,
            base,
            counter: Counter::begin(host_ticks),
        };
        let len = at!(guest_end) - BLOB;
        assert!(len <= SH - BLOB, "the guest runs into what comes after it");
        // SAFETY: these bytes are the guest's code in this program. Nobody writes there.
        let code = unsafe { Racy::new(NonNull::from(&guest_start), usize::try_from(len).unwrap()) };
        code.move_to(&machine.ram.bytes(Gpa(BLOB), len).unwrap());

        machine.put(BASE, (BASE + PAGE) | 3);
        machine.put(BASE + PAGE + 8 * (BASE >> 30), (BASE + 2 * PAGE) | 3);
        for big in 0..RAM >> 21 {
            machine.put(BASE + 2 * PAGE + 8 * big, (TABLES + big * PAGE) | 3);
        }
        for page in (BASE..BASE + RAM).step_by(PAGE as usize) {
            machine.put(entry_of(page), if page == WINDOW { 0 } else { leaf(page) });
        }

        // ldar x9, [x0]; dsb ishld; isb; b .+64
        let mut words = vec![0xc8df_fc09_u32, 0xd503_399f, 0xd503_3fdf, 0x1400_0010];
        words.resize(3 + 16, 0);
        for number in 0..64 {
            words.extend([0x5280_000f | number << 5, 0xd65f_03c0]); // movz w15, #number; ret
        }
        let all = machine
            .ram
            .bytes(Gpa(CODE), 4 * words.len() as u64)
            .unwrap();
        for (i, word) in words.iter().enumerate() {
            all.write(4 * i, word).unwrap();
        }
        machine
    }
    fn word(&self, at: u64) -> &AtomicU64 {
        self.ram.bytes(Gpa(at), 8).unwrap().view(0).unwrap()
    }
    pub fn put(&self, at: u64, value: u64) {
        self.word(at).store(value, SeqCst);
    }
    pub fn get(&self, at: u64) -> u64 {
        self.word(at).load(SeqCst)
    }

    /// The address that the guest has for this one.
    pub fn seen(&self, at: u64) -> u64 {
        at - BASE + self.base
    }

    /// Per-CPU 64-byte slot inside [`SH`]: flags for `await`, or up to 16 packed wrong answers (`diff | (bound << 8)`)
    /// recorded by `call`.
    fn slot(id: usize) -> u64 {
        SH + 256 + 64 * id as u64
    }

    /// Reads the wrong answers (`diff | (bound << 8)`) recorded by `call` in each CPU's slot.
    pub fn wrong_code_samples(&self, said: &[Said]) -> Vec<u32> {
        const MAX_SAMPLES: usize = 16;
        let mut samples = Vec::new();
        for (id, cpu) in said.iter().enumerate() {
            let count = usize::try_from(cpu.wrong)
                .unwrap_or(MAX_SAMPLES)
                .min(MAX_SAMPLES);
            if count == 0 {
                continue;
            }
            let bytes = self
                .ram
                .bytes(Gpa(Self::slot(id)), (4 * count) as u64)
                .unwrap();
            for i in 0..count {
                samples.push(bytes.read::<u32>(4 * i).unwrap());
            }
        }
        samples
    }

    /// What each guest finds in its registers. `guest.s` says what they are.
    pub fn registers(&self, id: usize, rounds: u64) -> [(u8, u64); 10] {
        [
            (0, self.seen(SH)),
            (1, self.seen(Self::slot(id))),
            (2, self.seen(Self::slot(usize::from(id == 0)))),
            (3, self.seen(WINDOW)),
            (4, self.seen(entry_of(WINDOW))),
            (5, leaf(FRAMES[0])),
            (6, leaf(FRAMES[1])),
            (7, self.seen(FRAMES[0])),
            (8, self.seen(CODE + 12)),
            (28, rounds),
        ]
    }

    /// A CPU as the guest's first instruction finds it.
    fn start(&self, id: usize, entry: u64, rounds: u64) -> CpuState {
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(entry);
        cpu.el1.vbar = VirtualAddress(BLOB);
        cpu.el1.mair = SystemValue(MAIR);
        cpu.el1.tcr = SystemValue(TCR);
        cpu.el1.sctlr = Sctlr(SCTLR);
        cpu.named.ttbr0 = SystemValue(BASE);
        cpu.counter = CounterSource::host(self.counter.began());
        for (number, value) in self.registers(id, rounds) {
            cpu.write_operand(register(number), RegisterValue(value));
        }
        cpu
    }

    /// Two addresses for a program's stack: one is a multiple of 16, and one isn't. Below them there is room.
    pub fn stacks(&self) -> [u64; 2] {
        let even = self.seen(BASE + RAM / 2);
        [even, even + 8]
    }
    /// EL0 may use every page but the one with the vectors, and only that one may run at EL1.
    fn give_pages_to_programs(&self) {
        let vectors = at!(fault_vectors);
        for page in (BASE..BASE + RAM).step_by(PAGE as usize) {
            if page != vectors {
                self.put(entry_of(page), leaf(page) | FOR_PROGRAMS);
            }
        }
    }
    /// Runs one of the faulting programs at EL0. Which exception ended it, and where?
    pub fn fault(&self, entry: u64) -> (Syndrome, u64) {
        self.give_pages_to_programs();
        let vectors = at!(fault_vectors);
        let mut cpu = self.start(0, entry, 0);
        cpu.pstate.el = ExceptionLevel::El0;
        cpu.pstate.sp = StackSelect::El0;
        cpu.el1.vbar = VirtualAddress(vectors);
        // Linux has the check of the stack on for its programs.
        cpu.el1.sctlr = Sctlr(SCTLR | 1 << 4);
        for (number, stack) in (0..).zip(self.stacks()) {
            cpu.write_operand(register(number), RegisterValue(stack));
        }
        let mut cpu = Cpu::new(self.shared(1), CpuId(0), cpu).unwrap();
        let (_, stop) = cpu.run(PART);
        let Stop::Event {
            event: Event::ProviderExit(exit),
            ..
        } = stop
        else {
            panic!("left with {stop:?}");
        };
        assert_eq!(exit.immediate, Immediate16::new(3));
        (cpu.state.el1.esr, cpu.state.el1.elr.0 - BASE)
    }

    /// Runs a program at EL1 to its `hvc`. Gives its CPU then, and how often it left translated code.
    pub fn alone(&self, entry: u64) -> (CpuState, u64) {
        let mut cpu = self.cpu(entry);
        let (_, stop) = cpu.run(PART);
        assert!(matches!(stop, Stop::Event { .. }), "left with {stop:?}");
        (cpu.state.clone(), cpu.work.dispatches)
    }
    /// The only CPU, about to run this.
    pub fn cpu(&self, entry: u64) -> Cpu {
        let start = self.start(0, entry, 0);
        Cpu::new(self.shared(1), CpuId(0), start).unwrap()
    }
    /// A CPU has the window's old page, and is away while another one changes that and flushes `others` more pages. Does the
    /// first one see the new page then?
    pub fn sees_the_new_page(&self, others: u64) -> bool {
        let shared = self.shared(2);
        let cpu = |id: usize, entry| {
            let start = self.start(id, entry, 0);
            Cpu::new(shared.clone(), CpuId(id as u32), start).unwrap()
        };
        self.put(entry_of(WINDOW), leaf(FRAMES[0]));
        self.put(FRAMES[0], 1);
        self.put(FRAMES[1], 2);
        let (mut one, mut other) = (cpu(0, at!(look)), cpu(1, at!(flush_often)));
        (other.state).write_operand(register(0), RegisterValue(others));
        let mut look = || {
            assert!(matches!(one.run(PART).1, Stop::Event { .. }));
            one.state.read_operand(register(9)).0
        };
        assert_eq!(look(), 1);
        assert!(matches!(other.run(PART).1, Stop::Event { .. }));
        look() == 2
    }
    /// What two calls of the window's code answer, with a new page and a flush of its space between them.
    pub fn calls_its_own(&self) -> [u64; 2] {
        self.two_answers();
        let (cpu, _) = self.alone(at!(call_own));
        [11, 12].map(|number| cpu.read_operand(register(number)).0)
    }
    /// Two functions in the frames for the window. They answer 1 and 2.
    fn two_answers(&self) {
        for (number, frame) in (1..).zip(FRAMES) {
            // movz w15, #number; ret
            self.put(frame, 0xd65f_03c0 << 32 | 0x5280_000f | number << 5);
        }
    }
    /// A program calls the window's code, the kernel gives that page its other frame and flushes the space, and the program
    /// calls again. The answers.
    pub fn a_program_calls_its_own(&self) -> [u64; 2] {
        self.two_answers();
        self.give_pages_to_programs();
        let mut cpu = self.cpu(at!(program_calls));
        cpu.state.el1.vbar = VirtualAddress(at!(fault_vectors));
        let mut answers = FRAMES.map(|_| 0);
        for (answer, frame) in answers.iter_mut().zip(FRAMES) {
            self.put(entry_of(WINDOW), leaf(frame) | FOR_PROGRAMS | NOT_GLOBAL);
            go(&mut cpu, at!(flush_the_space), ExceptionLevel::El1);
            go(&mut cpu, at!(program_calls), ExceptionLevel::El0);
            *answer = value(&cpu.state, 15);
        }
        answers
    }
    /// What a program reads in a page of its own, before and after the kernel gives that page another frame, and what each
    /// frame then has from the program. The CPU never stops between them, because it may forget everything when it does.
    pub fn a_program_reads_its_own(&self) -> [[u64; 2]; 2] {
        for (number, frame) in (1..).zip(FRAMES) {
            self.put(frame, number);
        }
        self.give_pages_to_programs();
        let [first, second] = FRAMES.map(|frame| leaf(frame) | FOR_PROGRAMS | NOT_GLOBAL);
        let entry = entry_of(WINDOW);
        self.put(entry, first);
        // The kernel writes there, and may not touch a program's page.
        let table = entry & !(PAGE - 1);
        self.put(entry_of(table), leaf(table));
        let mut cpu = self.cpu(at!(program_reads));
        cpu.state.el1.vbar = VirtualAddress(at!(next_page_vectors));
        for (number, with) in [(2, 0), (11, second), (12, entry), (14, 0)] {
            cpu.state
                .write_operand(register(number), RegisterValue(with));
        }
        go(&mut cpu, at!(program_reads), ExceptionLevel::El0);
        let read = [13, 15].map(|number| value(&cpu.state, number));
        [read, FRAMES.map(|frame| self.get(frame + 8))]
    }
    /// A CPU, about to run a program that uses so many pages by turns. They have the same places in every table of a CPU, and
    /// are all the window's first frame.
    fn goes_round(&self, shared: Arc<Shared>, id: u32, pages: u64, rounds: u64) -> Cpu {
        self.two_answers();
        for (number, frame) in (1..).zip(FRAMES) {
            self.put(frame + 8, number);
        }
        self.give_pages_to_programs();
        // All the RAM is there again behind itself, a few times.
        for big in 0..pages * (RAM >> 21) {
            let table = TABLES + big % (RAM >> 21) * PAGE;
            self.put(BASE + 2 * PAGE + 8 * big, table | 3);
        }
        let [first, second] = FRAMES.map(|frame| leaf(frame) | FOR_PROGRAMS | NOT_GLOBAL);
        let entry = entry_of(WINDOW);
        self.put(entry, first);
        let table = entry & !(PAGE - 1);
        self.put(entry_of(table), leaf(table));
        let start = self.start(id as usize, at!(program_goes_round), 0);
        let mut cpu = Cpu::new(shared, CpuId(id), start).unwrap();
        cpu.state.el1.vbar = VirtualAddress(at!(next_page_vectors));
        let with = [
            (10, SAME_PLACES),
            (11, second),
            (12, entry),
            (14, 1),
            (19, rounds),
            (21, 0),
            (22, 0),
            (23, 1),
            (24, pages),
        ];
        for (number, with) in with {
            (cpu.state).write_operand(register(number), RegisterValue(with));
        }
        cpu
    }
    /// The walks of a program that uses so many pages by turns, and how often its code left for a load or a store.
    pub fn costs_of_going_round(&self, pages: u64, rounds: u64) -> [u64; 2] {
        let mut cpu = self.goes_round(self.shared(1), 0, pages, rounds);
        go(&mut cpu, at!(program_goes_round), ExceptionLevel::El0);
        [cpu.work.stage1_walks, cpu.work.memory_exits]
    }
    /// A program uses pages by turns, all of them get another frame, and a flush says so. It comes from the program's own
    /// CPU, which doesn't stop for that, or from another one. What does the program find before and after?
    pub fn finds(&self, pages: u64, flushed: Flushed, by_another: bool) -> Found {
        let shared = self.shared(2);
        let mut cpu = self.goes_round(shared.clone(), 0, pages, ROUNDS);
        let set = |cpu: &mut Cpu, number, to| {
            (cpu.state).write_operand(register(number), RegisterValue(to));
        };
        set(&mut cpu, 2, flushed as u64);
        let mut sums = 0;
        if by_another {
            go(&mut cpu, at!(program_goes_round), ExceptionLevel::El0);
            sums = value(&cpu.state, 21) + value(&cpu.state, 22);
            let mut other = self.goes_round(shared, 1, pages, ROUNDS);
            set(&mut other, 2, flushed as u64);
            go(&mut other, at!(change_the_page), ExceptionLevel::El1);
            for (number, to) in [(21, 0), (22, 0), (23, 2)] {
                set(&mut cpu, number, to);
            }
        } else {
            set(&mut cpu, 14, 0);
        }
        go(&mut cpu, at!(program_goes_round), ExceptionLevel::El0);
        if !by_another {
            sums = value(&cpu.state, 27) + value(&cpu.state, 28);
        }
        let stored = FRAMES.map(|frame| {
            (0..pages)
                .map(|page| self.get(frame + 16 + 8 * page))
                .collect()
        });
        let after = value(&cpu.state, 21) + value(&cpu.state, 22);
        Found {
            sums: [sums, after],
            stored,
        }
    }
    /// The kernel calls the window's global code in two spaces, gives that page its other frame, and flushes it in the second
    /// one. What do both of them hear before and after?
    pub fn two_spaces_call(&self) -> [[u64; 2]; 2] {
        self.two_answers();
        let mut cpu = self.cpu(at!(kernel_calls));
        let spaces = [0, 1].map(|asid| BASE | asid << 48);
        let call = |cpu: &mut Cpu| {
            spaces.map(|space| {
                cpu.state.named.ttbr0 = SystemValue(space);
                go(cpu, at!(kernel_calls), ExceptionLevel::El1);
                value(&cpu.state, 15)
            })
        };
        self.put(entry_of(WINDOW), leaf(FRAMES[0]));
        let before = call(&mut cpu);
        self.put(entry_of(WINDOW), leaf(FRAMES[1]));
        (cpu.state).write_operand(register(10), RegisterValue(1 << 48 | WINDOW >> 12));
        go(&mut cpu, at!(flush_the_page), ExceptionLevel::El1);
        [before, call(&mut cpu)]
    }
    /// Three loads that aren't aligned: twice with the check for that off, and then with it on. What was the exception of each?
    pub fn odd_loads(&self) -> [Syndrome; 3] {
        let mut cpu = self.cpu(at!(odd_look));
        cpu.state.el1.vbar = VirtualAddress(at!(fault_vectors));
        (cpu.state).write_operand(register(11), RegisterValue(self.seen(SH) + 1));
        [0, 0, 1].map(|check| {
            cpu.state.el1.sctlr = Sctlr(SCTLR | check << 1);
            cpu.state.el1.esr = Syndrome(0);
            go(&mut cpu, at!(odd_look), ExceptionLevel::El1);
            cpu.state.el1.esr
        })
    }
    /// How often a CPU leaves translated code while it flushes a space so many times.
    pub fn leaves_beside_flushes(&self, flushes: u64) -> u64 {
        let mut cpu = self.cpu(at!(flush_space));
        (cpu.state).write_operand(register(0), RegisterValue(flushes));
        assert!(matches!(cpu.run(PART).1, Stop::Event { .. }));
        cpu.work.dispatches
    }
    /// How often a CPU gives its core away in so many turns of a loop that waits.
    pub fn gives_way(&self, turns: u64) -> u64 {
        let mut cpu = self.cpu(at!(wait_loop));
        (cpu.state).write_operand(register(0), RegisterValue(turns));
        assert!(matches!(cpu.run(2 * turns).1, Stop::Event { .. }));
        cpu.work.gave_way
    }
    /// How often a CPU walks the tables while it flushes another page so many times.
    pub fn walks_beside_flushes(&self, flushes: u64) -> u64 {
        self.put(entry_of(WINDOW), leaf(FRAMES[0]));
        let mut cpu = self.cpu(at!(flush_beside));
        (cpu.state).write_operand(register(0), RegisterValue(flushes));
        assert!(matches!(cpu.run(PART).1, Stop::Event { .. }));
        cpu.work.stage1_walks
    }
    /// What so many CPUs share.
    fn shared(&self, cpus: usize) -> Arc<Shared> {
        let no_images = Images::after(0, 1 << 40).unwrap();
        let cpus = CpuCount::new(cpus as u32).unwrap();
        let budget = TranslationBudget::DEFAULT;
        Arc::new(Shared::new(self.ram.clone(), no_images, cpus, budget).unwrap())
    }

    /// Until every CPU is through, or one doesn't get on. Then it says why.
    pub fn run(&self, cpus: &[u64], rounds: u64) -> Result<Vec<Said>, String> {
        let shared = self.shared(cpus.len());
        let places: Vec<[AtomicU64; 2]> = cpus.iter().map(|_| Default::default()).collect();
        let ready = Barrier::new(cpus.len());
        let (tell, news) = channel();
        thread::scope(|s| {
            for (id, &entry) in cpus.iter().enumerate() {
                let (shared, place) = (shared.clone(), &places[id]);
                let (ready, tell) = (&ready, tell.clone());
                let start = self.start(id, entry, rounds);
                s.spawn(move || {
                    stay_apart(id, cpus.len());
                    let mut cpu = Cpu::new(shared, CpuId(id as u32), start).unwrap();
                    ready.wait();
                    let end = run_cpu(&mut cpu, place);
                    // Whoever watches may have given up on us.
                    let _ = tell.send((id, end));
                });
            }
            drop(tell);
            let kick_all = || (0..cpus.len()).for_each(|id| kick(&shared, id));
            watch(cpus, &places, &news, &kick_all)
        })
    }

    /// Kicks a CPU and then enters it. How many blocks did it run, and did it move?
    pub fn enter_kicked(&self, entry: u64) -> (u64, bool) {
        let shared = self.shared(1);
        let start = self.start(0, entry, 1000);
        let mut cpu = Cpu::new(shared.clone(), CpuId(0), start).unwrap();
        kick(&shared, 0);
        let (blocks, _) = cpu.run(PART);
        (blocks, cpu.state.pc.0 != entry)
    }

    /// Kicks a CPU that is in a loop without an end. It has to come back.
    pub fn kick_a_loop(&self, entry: u64) -> String {
        let shared = self.shared(1);
        let rounds = AtomicU64::new(0);
        thread::scope(|s| {
            let cpu = s.spawn(|| {
                let start = self.start(0, entry, 0);
                let mut cpu = Cpu::new(shared.clone(), CpuId(0), start).unwrap();
                let _ = cpu.run(1_000);
                rounds.store(value(&cpu.state, 19), SeqCst);
                let (_, stop) = cpu.run(u64::MAX);
                format!("{stop:?}")
            });
            while rounds.load(SeqCst) == 0 && !cpu.is_finished() {
                hint::spin_loop();
            }
            kick(&shared, 0);
            cpu.join().unwrap()
        })
    }
}

fn kick(shared: &Shared, cpu: usize) {
    shared.interrupts.door(CpuId(cpu as u32)).control.kick();
}
pub fn register(number: u8) -> OperandRegister {
    OperandRegister::Gpr(Gpr::new(number).unwrap())
}
fn value(cpu: &CpuState, number: u8) -> u64 {
    cpu.read_operand(register(number)).0
}

fn run_cpu(cpu: &mut Cpu, place: &[AtomicU64; 2]) -> Result<Said, String> {
    loop {
        let (_, stop) = cpu.run(PART);
        place[0].store(value(&cpu.state, 19), Relaxed);
        place[1].store(cpu.state.pc.0, Relaxed);
        match stop {
            Stop::Budget => {}
            Stop::Kicked => return Err("was kicked".to_owned()),
            Stop::Event {
                event: Event::ProviderExit(exit),
                ..
            } if exit.immediate == Immediate16::new(2) => {
                return Ok(Said {
                    rounds: value(&cpu.state, 19),
                    met: value(&cpu.state, 20),
                    wrong: value(&cpu.state, 21),
                    cut_short: cpu.work.moved_under_a_block,
                });
            }
            other @ (Stop::Reschedule
            | Stop::SgiSent
            | Stop::GoOut
            | Stop::GiveWay
            | Stop::Fetch(_)
            | Stop::Tables(_)
            | Stop::Event { .. }
            | Stop::Translate(_)
            | Stop::Execute(_)
            | Stop::NoRoom(_)
            | Stop::BadExit(_)
            | Stop::Broken) => {
                let el1 = &cpu.state.el1;
                return Err(format!(
                    "left with {other:?}, after {:?} at {:x?}",
                    el1.esr, el1.elr
                ));
            }
        }
    }
}

type News = std::sync::mpsc::Receiver<(usize, Result<Said, String>)>;
pub fn watch(
    cpus: &[u64],
    places: &[[AtomicU64; 2]],
    news: &News,
    kick_all: &dyn Fn(),
) -> Result<Vec<Said>, String> {
    let start = Instant::now();
    let mut said: Vec<Option<Said>> = cpus.iter().map(|_| None).collect();
    let mut seen = vec![(0, start); cpus.len()];
    let mut why: Option<String> = None;
    loop {
        match news.recv_timeout(Duration::from_millis(50)) {
            Ok((id, Ok(end))) => said[id] = Some(end),
            Ok((id, Err(reason))) => {
                let reason = format!("CPU {id} {reason}");
                why = Some(match why {
                    Some(first) => format!("{first}; {reason}"),
                    None => reason,
                });
                // The others wait for it.
                kick_all();
            }
            // Each has said how it ended, or panicked. The scope passes a panic on.
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        let now = Instant::now();
        for (id, (rounds, since)) in seen.iter_mut().enumerate() {
            let is = places[id][0].load(Relaxed);
            if is != *rounds || said[id].is_some() {
                (*rounds, *since) = (is, now);
            }
        }
        let stuck = seen.iter().position(|(_, since)| now - *since > STUCK);
        if why.is_none() && (stuck.is_some() || now - start > LIMIT) {
            let mut story = match stuck {
                Some(id) => format!("CPU {id} got no further for {STUCK:?}"),
                None => format!("it wasn't over after {LIMIT:?}"),
            };
            for (id, place) in places.iter().enumerate() {
                let [rounds, pc] = [0, 1].map(|i| place[i].load(Relaxed));
                // A thread on the host's own CPU says so only when it's back.
                if pc == 0 {
                    continue;
                }
                let pc = pc.wrapping_sub(cpus[id]).cast_signed();
                let _ = write!(
                    story,
                    "; CPU {id} is {pc:#x} after its label, in round {rounds}"
                );
            }
            why = Some(story);
            kick_all();
        } else if why.is_some() && now - start > LIMIT + 3 * STUCK {
            // Nobody can end such a thread, and the scope would wait for it.
            eprintln!("a CPU never came back after a kick: {why:?}");
            std::process::exit(101);
        }
    }
    match why {
        Some(why) => Err(why),
        None => Ok(said.into_iter().flatten().collect()),
    }
}
