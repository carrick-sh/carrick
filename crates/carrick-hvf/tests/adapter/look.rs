//! One look at a CPU while it runs, and what must not get lost by it.
use super::*;
use carrick_machine::{CpuLook, KernelVa, LooksAtCpus, Missed, Seen, Sees, TableRegister};
use std::sync::Condvar;

// As `_guest`: X0 is the data page and X1 the CPU's number, and the first words say where each begins.
global_asm!(
    ".balign 4096",
    ".globl _looked_at",
    "_looked_at:",
    ".quad Lstand - _looked_at, Lstands - _looked_at, Lsleep - _looked_at, Lprogram - _looked_at",
    ".quad Lalarm - _looked_at, Lalarm_waits - _looked_at",
    ".quad Lthread - _looked_at, Ltraps - _looked_at, Ltrapped - _looked_at",
    // Says that it's there, and stands still with numbers that the test knows.
    "Lstand:",
    "mov x2, #0x144",
    "msr sp_el0, x2",
    "mov x2, #0x140",
    "mov sp, x2",
    "mov x19, #0x113",
    "mov x29, #0x11d",
    "mov x30, #0x11e",
    "mov x2, #1",
    "str x2, [x0, x1, lsl #3]",
    "Lstands: b Lstands",
    // Level 1 on the stack pointer of level 0, as our kernel's threads.
    "Lthread:",
    "mov x2, #0x144",
    "msr sp_el0, x2",
    "mov x2, #0x140",
    "mov sp, x2",
    "msr spsel, #0",
    "mov x2, #1",
    "str x2, [x0, x1, lsl #3]",
    "b Lstands",
    // A program with numbers that the test knows. It calls the kernel at once, and that stands still at its vector.
    "Ltraps:",
    "adr x2, Ltrap_vectors",
    "msr vbar_el1, x2",
    "mov x2, #1",
    "str x2, [x0, x1, lsl #3]",
    "adr x2, Lcalls",
    "mov x3, #0x40000000",
    "add x2, x2, x3",
    "msr elr_el1, x2",
    "mov x2, #0x3c0",
    "msr spsr_el1, x2",
    "mov x19, #0x7113",
    "mov x29, #0x711d",
    "mov x30, #0x711e",
    "eret",
    "Lcalls: svc #0",
    // Every interrupt is masked, and none comes. So it sleeps for good.
    "Lsleep: wfi",
    "b Lsleep",
    // A program at level 0, a GiB further up, where it may run this page.
    "Lprogram:",
    "adr x2, Lin_program",
    "mov x3, #0x40000000",
    "add x2, x2, x3",
    "msr elr_el1, x2",
    "mov x2, #0x3c0",
    "msr spsr_el1, x2",
    "eret",
    "Lin_program: b Lin_program",
    // CPU 0 alone. Sleeps until its alarm, again and again. Word 0 counts them, and word 1 says when the next one is due. The interrupt
    // stays masked: it ends WFI all the same.
    "Lalarm:",
    "mov x2, #0x08000000",
    "mov w3, #0x12", // affinity routing, group 1
    "str w3, [x2]",
    "2: ldr w3, [x2]",
    "tbnz w3, #31, 2b",
    "mov x5, #0x0a000000", // the first redistributor is CPU 0's
    "ldr w3, [x5, #0x14]",
    "and w3, w3, #0xfffffffd",
    "str w3, [x5, #0x14]",
    "3: ldr w3, [x5, #0x14]",
    "tbnz w3, #2, 3b",
    "add x5, x5, #0x10000", // its second page has the CPU's own interrupts, and 27 is the alarm
    "mov w3, #-1",
    "str w3, [x5, #0x80]", // group 1
    "mov w3, #0x80808080",
    "str w3, [x5, #0x418]", // priority
    "mov w3, #0x08000000",
    "str w3, [x5, #0x100]",
    "dsb sy",
    "mov x3, #7",
    "msr s3_0_c12_c12_5, x3", // ICC_SRE_EL1
    "isb",
    "mov x3, #0xff",
    "msr s3_0_c4_c6_0, x3", // ICC_PMR_EL1
    "mov x3, #1",
    "msr s3_0_c12_c12_7, x3", // ICC_IGRPEN1_EL1
    "isb",
    "4: mrs x2, cntvct_el0",
    "add x2, x2, #0x10, lsl #12", // 2.7 ms at 24 MHz
    "msr cntv_cval_el0, x2",
    "mov x3, #1",
    "msr cntv_ctl_el0, x3",
    "isb",
    "str x2, [x0, #8]",
    "5: dsb sy",
    "Lalarm_waits: wfi",
    "isb",
    "mrs x3, cntv_ctl_el0",
    "tbz x3, #2, 5b", // it isn't due
    "msr cntv_ctl_el0, xzr",
    "isb",
    "ldr x3, [x0]",
    "add x3, x3, #1",
    "str x3, [x0]",
    "b 4b",
    ".balign 2048",
    "Ltrap_vectors:",
    ".space 0x400", // from level 1
    "Ltrapped: b Ltrapped",
    ".balign 4096",
);
unsafe extern "C" {
    static looked_at: [u64; 4096 / 8];
}
#[derive(Clone, Copy)]
enum At {
    Stand,
    Stands,
    Sleep,
    Program,
    Alarm,
    AlarmWaits,
    Thread,
    Traps,
    Trapped,
}
/// Behind the data page.
const LOOKED_AT: u64 = DATA + 0x1000;
const GIB: u64 = 1 << 30;
impl At {
    fn place(self) -> u64 {
        // SAFETY: the words above, which nothing changes.
        LOOKED_AT + unsafe { looked_at[self as usize] }
    }
}
/// Puts the programs above into a machine that isn't running yet, and shows them a second time a GiB further up, for level 0.
fn with_programs(m: Machine) -> Machine {
    // SAFETY: as above.
    let words = bytes_of(unsafe { &looked_at });
    m.bytes(LOOKED_AT, 4096).copy_from(words);
    // Both levels may read it, and nobody may write.
    m.set(TABLE + (CODE / GIB + 1) * 8, CODE | 0x7c1);
    m
}
/// Where `_guest` has its one WFI.
fn idle_waits() -> u64 {
    const WFI: u32 = 0xd503_207f;
    // SAFETY: as above.
    let mut words = Cursor::new(bytes_of(unsafe { &guest }));
    let mut words = std::iter::from_fn(|| words.take::<u32>());
    CODE + 4 * words.position(|word| word == WFI).unwrap() as u64
}
/// The CPU sleeps in this WFI. A look ends it, so the CPU stands right behind. If the look came just before it, the CPU stands at it.
fn sleeps(saw: &Result<Seen, Missed>, at: u64) -> bool {
    let places = [at, at + 4].map(KernelVa);
    matches!(saw, Ok(Seen::InTheKernel(registers)) if places.contains(&registers.pc))
}

/// Keeps what each look says, in its order.
#[derive(Default)]
struct Heard(Mutex<Vec<CpuLook>>, Condvar);
impl Sees for Heard {
    fn saw(&self, look: CpuLook) {
        self.0.lock().unwrap().push(look);
        self.1.notify_all();
    }
}
impl Heard {
    /// All of them, once there are so many.
    fn all(&self, n: usize) -> Vec<CpuLook> {
        let all = self.0.lock().unwrap();
        let few = |all: &mut Vec<CpuLook>| all.len() < n;
        let (all, waited) = self.1.wait_timeout_while(all, STUCK, few).unwrap();
        assert!(!waited.timed_out(), "only {all:x?} was heard");
        all.clone()
    }
}
/// Asks these CPUs, and waits until each has said something.
fn ask(vm: &Vm, cpus: &[u32]) -> Vec<Result<Seen, Missed>> {
    let heard = Arc::new(Heard::default());
    let to: Arc<dyn Sees> = heard.clone();
    drop(vm.ask(cpus.iter().map(|&cpu| CpuId(cpu)), &to));
    let mut all = heard.all(cpus.len());
    all.sort_by_key(|look| look.cpu.0);
    all.into_iter().map(|look| look.saw).collect()
}

/// Whoever rings is kept here, outside of the guest, until the test lets go.
#[derive(Default)]
struct Keeps(Mutex<Kept>, Condvar);
#[derive(Default)]
struct Kept {
    came: u64,
    may_go: u64,
}
impl Bell for Keeps {
    fn ring(&self, _: CpuId) {
        let mut now = self.0.lock().unwrap();
        now.came += 1;
        let me = now.came;
        self.1.notify_all();
        drop(self.1.wait_while(now, |now| now.may_go < me).unwrap());
    }
}
impl Keeps {
    fn wait_for(&self, nth: u64) {
        let now = self.0.lock().unwrap();
        let few = |now: &mut Kept| now.came < nth;
        let (_now, waited) = self.1.wait_timeout_while(now, STUCK, few).unwrap();
        assert!(!waited.timed_out(), "nobody rang {nth} times");
    }
    fn let_go(&self, nth: u64) {
        self.0.lock().unwrap().may_go = nth;
        self.1.notify_all();
    }
}

/// One stands, one sleeps, one runs a program, and one is kept outside of the guest, so it can't answer. Only the test ends any of it.
#[test]
fn a_look_says_where_each_cpu_is() {
    let keeps = Arc::new(Keeps::default());
    let m = with_programs(Machine::with_bell(4, keeps.clone(), Arc::default()));
    let entry = |CpuId(cpu)| match cpu {
        0 => m.entry(At::Stand.place()),
        1 => m.entry(At::Sleep.place()),
        2 => m.entry(At::Program.place()),
        _ => m.entry(Program::Ring.start()),
    };
    m.while_each_runs(entry, |stops| {
        keeps.wait_for(1);
        until("CPU 0 never came up", || m.get(DATA) == 1);
        until("CPU 2 never came to its program", || {
            ask(&m.vm, &[2]) == [Ok(Seen::InAProgram)]
        });
        for _ in 0..100 {
            let all = ask(&m.vm, &[0, 1, 2]);
            let Ok(Seen::InTheKernel(registers)) = &all[0] else {
                panic!("the CPU that works: {all:x?}")
            };
            assert_eq!(registers.pc, KernelVa(At::Stands.place()), "its place");
            for (which, value) in [
                (0, DATA),
                (1, 0),
                (19, 0x113),
                (29, 0x11d),
                (30, 0x11e),
                (31, 0x140),
            ] {
                let said = registers.get(TableRegister(which));
                assert_eq!(said, Some(value), "register {which}");
            }
            assert!(sleeps(&all[1], At::Sleep.place()), "it sleeps: {all:x?}");
            assert_eq!(all[2], Ok(Seen::InAProgram));
        }

        // The kept one says nothing, and the others don't wait for it.
        let heard = Arc::new(Heard::default());
        let to: Arc<dyn Sees> = heard.clone();
        drop(m.vm.ask([CpuId(3)], &to));
        ask(&m.vm, &[0, 1, 2]);
        assert_eq!(heard.all(0), [], "it can't have answered");
        drop(m.vm.lookout().close());
        assert_eq!(heard.all(1)[0].saw, Err(Missed::Late));
        keeps.let_go(u64::MAX);
        let stopped: u64 = stops.iter().map(|stop| stop.load(SeqCst)).sum();
        assert_eq!(stopped, 0, "a look isn't a kick");
    });
    let nobody = ask(&m.vm, &[0]);
    assert_eq!(nobody, [Err(Missed::NotRunning)], "all CPUs are gone");
}

/// Our kernel's threads use the stack pointer of level 0 while they are at level 1. Only a trap uses the other one.
#[test]
fn a_look_takes_the_stack_that_is_used() {
    let m = with_programs(Machine::new(1));
    m.while_each_runs(
        |_| m.entry(At::Thread.place()),
        |_| {
            until("the CPU never came up", || m.get(DATA) == 1);
            let all = ask(&m.vm, &[0]);
            let Ok(Seen::InTheKernel(registers)) = &all[0] else {
                panic!("the CPU that works: {all:?}")
            };
            let stack = registers.get(TableRegister(31));
            assert_eq!(stack, Some(0x144), "the stack that it uses");
        },
    );
}
/// The CPU has just come into the kernel, and nobody has put the program's numbers away yet. So a look has them, and never prints them.
#[test]
fn right_behind_a_trap_the_numbers_are_a_programs() {
    let m = with_programs(Machine::new(1));
    m.while_each_runs(
        |_| m.entry(At::Traps.place()),
        |_| {
            until("the CPU never came up", || m.get(DATA) == 1);
            let mut all = Vec::new();
            until("the program never called the kernel", || {
                all = ask(&m.vm, &[0]);
                let at = KernelVa(At::Trapped.place());
                matches!(&all[0], Ok(Seen::InTheKernel(registers)) if registers.pc == at)
            });
            let Ok(Seen::InTheKernel(registers)) = &all[0] else {
                unreachable!("it was there just now")
            };
            for (which, value) in [(19, 0x7113), (29, 0x711d), (30, 0x711e)] {
                let said = registers.get(TableRegister(which));
                assert_eq!(said, Some(value), "register {which} is the program's");
                let printed = [format!("{all:?}"), format!("{all:x?}")];
                let shown = [value.to_string(), format!("{value:x}")];
                let is_there = |one: &String| shown.iter().any(|value| one.contains(value));
                assert!(
                    !printed.iter().any(is_there),
                    "somebody could post it: {printed:?}"
                );
            }
        },
    );
}

/// A CPU is kept outside of the guest until it has been asked twice. What it says then belongs to the second question alone.
#[test]
fn a_late_answer_is_no_answer() {
    let keeps = Arc::new(Keeps::default());
    let m = Machine::with_bell(1, keeps.clone(), Arc::default());
    m.while_running(Program::Ring, |_| {
        let heard = Arc::new(Heard::default());
        let to: Arc<dyn Sees> = heard.clone();
        keeps.wait_for(1);
        drop(m.vm.ask([CpuId(0)], &to));
        let between = m.vm.now().0 + 1;
        until("the clock stands", || m.vm.now().0 > between);
        drop(m.vm.ask([CpuId(0)], &to));
        // It answers on its way in, so before it can ring again.
        keeps.let_go(1);
        keeps.wait_for(2);
        let all = heard.all(2);
        let [late, second] = &all[..] else {
            panic!("a question has another end: {all:x?}")
        };
        assert_eq!(late.saw, Err(Missed::Late));
        assert!(late.asked.0 <= between, "the late one is the second");
        assert!(second.asked.0 > between, "a late answer counts");
        assert!(matches!(second.saw, Ok(Seen::InTheKernel(_))), "{all:x?}");
        assert_eq!(late.answered, None);
        assert!(second.answered >= Some(second.asked), "{all:x?}");
        // Nobody looks any more, so nobody hears what it would say now.
        drop(m.vm.ask([CpuId(0)], &to));
        drop(m.vm.lookout().close());
        keeps.let_go(2);
        keeps.wait_for(3);
        let all = heard.all(3);
        assert_eq!(all[2].saw, Err(Missed::Late));
        assert_eq!(all.len(), 3, "a question has another end");
        keeps.let_go(u64::MAX);
    });
}

/// Does something to the CPU while it's out for the look.
struct Meanwhile<F> {
    does: F,
    looks: AtomicU64,
}
impl<F: Fn(CpuLook) + Send + Sync + 'static> Sees for Meanwhile<F> {
    fn saw(&self, look: CpuLook) {
        (self.does)(look);
        self.looks.fetch_add(1, SeqCst);
    }
}
impl<F: Fn(CpuLook) + Send + Sync + 'static> Meanwhile<F> {
    fn new(does: F) -> Arc<Meanwhile<F>> {
        let looks = AtomicU64::new(0);
        Arc::new(Meanwhile { does, looks })
    }
    /// One look at CPU 0, and it's over. No other is on its way then: that one would end the CPU's next sleep, and hide what this one lost.
    fn look(self: &Arc<Self>, vm: &Vm) {
        let (before, to) = (self.looks.load(SeqCst), self.clone());
        let to: Arc<dyn Sees> = to;
        drop(vm.ask([CpuId(0)], &to));
        until("nobody looked", || self.looks.load(SeqCst) > before);
    }
}

/// Somebody kicks the CPU just when it's out for a look. If the kick got lost, the program would ring three times and halt.
#[test]
fn a_look_takes_no_kick() {
    let m = Machine::new(1);
    let (mut cpu, all) = m.bind(Program::Halt.start());
    let vm = m.vm.clone();
    let meanwhile = Meanwhile::new(move |_| vm.kick(CpuId(0)));
    let kicks: Arc<dyn Sees> = meanwhile.clone();
    let looks = || meanwhile.looks.load(SeqCst);
    for round in 1..=1000 {
        drop(m.vm.ask([CpuId(0)], &kicks));
        let stop = cpu.run(&all);
        assert!(
            matches!(stop, Stop::Kicked),
            "a look took a kick in round {round}: {stop:?}"
        );
        assert_eq!(looks(), round, "nobody looked");
    }
    // Now a kick is there first, and the look still gets its answer. Its own kick and the first one are the same to the CPU.
    m.vm.kick(CpuId(0));
    drop(m.vm.ask([CpuId(0)], &kicks));
    assert!(matches!(cpu.run(&all), Stop::Kicked), "both kicks");
    assert_eq!(looks(), 1001, "a kick took a look");
    assert_eq!(m.rings.1.load(SeqCst), 0, "the guest ran");
    // And nothing is left over.
    assert!(matches!(cpu.run(&all), Stop::Halted(HaltCode(0x0102_0304))));
}

/// The same, and the CPU sleeps in the guest when it's asked.
#[test]
fn a_look_takes_no_kick_from_a_sleeper() {
    let m = with_programs(Machine::new(1));
    let vm = m.vm.clone();
    let kicks = Meanwhile::new(move |_| vm.kick(CpuId(0)));
    m.while_each_runs(
        |_| m.entry(At::Sleep.place()),
        |stops| {
            for round in 1..=1000 {
                kicks.look(&m.vm);
                until("a look took a kick", || stops[0].load(SeqCst) == round);
            }
        },
    );
}
/// Asks the CPU that rings, on its own thread. So the exit is sent while that CPU is out for something else.
#[derive(Default)]
struct AsksWhoRings {
    /// It asks once.
    asks: Mutex<Option<Asks>>,
    /// How often the CPU had come out when it was asked.
    exits: AtomicU64,
}
struct Asks {
    vm: Arc<Vm>,
    to: Arc<dyn Sees>,
}
impl Bell for AsksWhoRings {
    fn ring(&self, cpu: CpuId) {
        if let Some(Asks { vm, to }) = self.asks.lock().unwrap().take() {
            self.exits.store(vm.exits(), SeqCst);
            drop(vm.ask([cpu], &to));
        }
    }
}
/// A CPU answers before it goes back in, whatever it came out for. So the answer needs no exit of its own. If one is sent just while the CPU
/// comes out for a ring, that run may use it up, and nothing would bring the CPU out again (seen on an M4, #5429).
#[test]
fn a_question_waits_for_no_exit() {
    let bell = Arc::new(AsksWhoRings::default());
    let m = Machine::with_bell(1, bell.clone(), Arc::default());
    let (mut cpu, all) = m.bind(Program::Halt.start());
    let (vm, answered) = (m.vm.clone(), Arc::new(AtomicU64::new(0)));
    let exits = answered.clone();
    let sees = Meanwhile::new(move |look: CpuLook| {
        assert!(matches!(look.saw, Ok(Seen::InTheKernel(_))), "{look:x?}");
        exits.store(vm.exits(), SeqCst)
    });
    *bell.asks.lock().unwrap() = Some(Asks {
        vm: m.vm.clone(),
        to: sees.clone(),
    });
    assert!(
        matches!(cpu.run(&all), Stop::Halted(_)),
        "it rings, and ends"
    );
    assert_eq!(sees.looks.load(SeqCst), 1, "nobody looked");
    let [asked, answered] = [&bell.exits, &*answered].map(|exits| exits.load(SeqCst));
    assert_eq!(answered, asked, "the CPU went back in first");
}

/// The CPU sleeps, comes out for a look, and its interrupt is sent just then.
#[test]
fn a_look_takes_no_interrupt() {
    let m = Machine::new(1);
    let (vm, at, sent) = (m.vm.clone(), idle_waits(), Arc::new(AtomicU64::new(0)));
    let sends = sent.clone();
    let wakes = Meanwhile::new(move |look: CpuLook| {
        if sleeps(&look.saw, at) {
            vm.interrupt(CpuId(0));
            sends.fetch_add(1, SeqCst);
        }
    });
    m.while_running(Program::Idle, |_| {
        until("the CPU never came up", || m.get(DATA + 0x200) == 1);
        for round in 1..=1000 {
            // It may still be on its way back to sleep.
            until("the CPU never slept", || {
                wakes.look(&m.vm);
                sent.load(SeqCst) == round
            });
            until("a look took an interrupt", || m.get(DATA) == round);
        }
    });
}
/// The CPU sleeps until its own alarm, and that comes while it's out for a look.
#[test]
fn a_look_takes_no_alarm() {
    let m = with_programs(Machine::new(1));
    let (vm, met) = (m.vm.clone(), Arc::new(AtomicU64::new(0)));
    let meets = met.clone();
    let waits = Meanwhile::new(move |look: CpuLook| {
        let due: u64 = vm.ram().bytes(Gpa(DATA + 8), 8).unwrap().read(0).unwrap();
        if sleeps(&look.saw, At::AlarmWaits.place()) && vm.now().0 < due {
            until("the clock stands", || vm.now().0 > due);
            meets.fetch_add(1, SeqCst);
        }
    });
    m.while_each_runs(
        |_| m.entry(At::Alarm.place()),
        |_| {
            for round in 1..=100 {
                let mut before = 0;
                until("no alarm came during a look", || {
                    before = m.get(DATA);
                    waits.look(&m.vm);
                    met.load(SeqCst) == round
                });
                until("a look took an alarm", || m.get(DATA) > before);
            }
        },
    );
}
