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
    ".quad Lalarm - _looked_at, Lalarm_waits - _looked_at, Lipi - _looked_at, Lsends - _looked_at",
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
    "ldr x4, [x0, #0x18]", // for measuring: the test says how long
    "add x2, x2, x4",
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
    // CPU 0 alone. Sleeps until another CPU sends it interrupt 0, and counts them in word 0.
    "Lipi:",
    "mov x2, #0x08000000",
    "mov w3, #0x12",
    "str w3, [x2]",
    "2: ldr w3, [x2]",
    "tbnz w3, #31, 2b",
    "mov x5, #0x0a000000",
    "ldr w3, [x5, #0x14]",
    "and w3, w3, #0xfffffffd",
    "str w3, [x5, #0x14]",
    "3: ldr w3, [x5, #0x14]",
    "tbnz w3, #2, 3b",
    "add x5, x5, #0x10000",
    "mov w3, #-1",
    "str w3, [x5, #0x80]",
    "mov w3, #0x80808080",
    "str w3, [x5, #0x400]",
    "mov w3, #1",
    "str w3, [x5, #0x100]",
    "dsb sy",
    "mov x3, #7",
    "msr s3_0_c12_c12_5, x3",
    "isb",
    "mov x3, #0xff",
    "msr s3_0_c4_c6_0, x3",
    "mov x3, #1",
    "msr s3_0_c12_c12_7, x3",
    "isb",
    "mov x3, #1",
    "str x3, [x0, #0x48]", // it's up
    "5: dsb sy",
    "wfi",
    "6: mrs x9, s3_0_c12_c12_0", // ICC_IAR1_EL1
    "cmp x9, #1020",
    "b.ge 5b",
    "msr s3_0_c12_c12_1, x9", // ICC_EOIR1_EL1
    "isb",
    "ldr x3, [x0]",
    "add x3, x3, #1",
    "str x3, [x0]",
    "b 6b",
    // Another CPU. Sends one whenever word 8 changes.
    "Lsends:",
    "mov x3, #7",
    "msr s3_0_c12_c12_5, x3",
    "isb",
    "mov x4, #0",
    "2: ldr x3, [x0, #0x40]",
    "cmp x3, x4",
    "b.eq 2b",
    "mov x4, x3",
    "dsb sy",
    "mov x5, #1",             // interrupt 0, to the CPU with affinity 0
    "msr s3_0_c12_c11_5, x5", // ICC_SGI1R_EL1
    "isb",
    "b 2b",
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
    Ipi,
    Sends,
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
    cpus.iter().for_each(|&cpu| vm.ask(CpuId(cpu), &to));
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
        m.vm.ask(CpuId(3), &to);
        ask(&m.vm, &[0, 1, 2]);
        assert_eq!(heard.all(0), [], "it can't have answered");
        m.vm.lookout().close();
        assert_eq!(heard.all(1)[0].saw, Err(Missed::Late));
        keeps.let_go(u64::MAX);
        let stopped: u64 = stops.iter().map(|stop| stop.load(SeqCst)).sum();
        assert_eq!(stopped, 0, "a look isn't a kick");
    });
    let nobody = ask(&m.vm, &[0]);
    assert_eq!(nobody, [Err(Missed::NotRunning)], "all CPUs are gone");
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
        m.vm.ask(CpuId(0), &to);
        let between = m.vm.now().0 + 1;
        until("the clock stands", || m.vm.now().0 > between);
        m.vm.ask(CpuId(0), &to);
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
        // Nobody looks any more, so nobody hears what it would say now.
        m.vm.ask(CpuId(0), &to);
        m.vm.lookout().close();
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
        vm.ask(CpuId(0), &to);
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
        m.vm.ask(CpuId(0), &kicks);
        let stop = cpu.run(&all);
        assert!(
            matches!(stop, Stop::Kicked),
            "a look took a kick in round {round}: {stop:?}"
        );
        assert_eq!(looks(), round, "nobody looked");
    }
    // Now the kick is there first, and the look still gets its answer.
    m.vm.kick(CpuId(0));
    m.vm.ask(CpuId(0), &kicks);
    assert!(matches!(cpu.run(&all), Stop::Kicked), "the first kick");
    assert!(matches!(cpu.run(&all), Stop::Kicked), "the look's own");
    assert_eq!(looks(), 1001, "a kick took a look");
    assert_eq!(m.rings.1.load(SeqCst), 0, "the guest ran");
    // And nothing is left over.
    assert!(matches!(cpu.run(&all), Stop::Halted(HaltCode(0x0102_0304))));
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

/// For measuring only: each look has to end one run. Without a pause, and with one that wanders over 0 to 40 us, so that it meets the CPU on
/// its way in, while it falls asleep and while it comes out. If a CPU doesn't answer for 3 s, both sides say what they did last, and one more
/// exit is sent.
#[test]
fn experiment_each_exit_ends_a_run() {
    for pauses in [false, true] {
        for (name, at) in [
            ("busy", At::Stand),
            ("asleep", At::Sleep),
            ("alarms", At::Alarm),
        ] {
            let cpus: u32 = if matches!(at, At::Alarm) { 1 } else { 4 };
            let m = with_programs(Machine::new(cpus));
            m.while_each_runs(
                |_| m.entry(at.place()),
                |_| {
                    let (start, mut lost, mut round, mut longest) =
                        (Instant::now(), 0, 0u64, Duration::ZERO);
                    while start.elapsed() < Duration::from_secs(6) && lost < 3 {
                        round += 1;
                        if pauses {
                            let (from, ticks) = (now(), round.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 54);
                            while now() - from < ticks {}
                        }
                        let heard = Arc::new(Heard::default());
                        let to: Arc<dyn Sees> = heard.clone();
                        (0..cpus).for_each(|cpu| m.vm.ask(CpuId(cpu), &to));
                        let asked = Instant::now();
                        while heard.0.lock().unwrap().len() < cpus as usize {
                            std::hint::spin_loop();
                            if asked.elapsed() < Duration::from_secs(3) {
                                continue;
                            }
                            lost += 1;
                            println!("LOST {name} pauses {pauses} round {round}");
                            println!("{}", carrick_hvf::watch::says(cpus));
                            let second = Arc::new(Heard::default());
                            let again: Arc<dyn Sees> = second.clone();
                            (0..cpus).for_each(|cpu| m.vm.ask(CpuId(cpu), &again));
                            thread::park_timeout(Duration::from_secs(1));
                            println!("asked again:\n{}", carrick_hvf::watch::says(cpus));
                            println!("first {:x?}", heard.0.lock().unwrap());
                            println!("second {:x?}", second.0.lock().unwrap());
                            break;
                        }
                        longest = longest.max(asked.elapsed());
                    }
                    println!("EACH {name} pauses {pauses}: {round} rounds of {cpus}, lost {lost}, longest {longest:?}");
                },
            );
        }
    }
}
/// For measuring only: the same for kicks. `run` has to return for each.
#[test]
fn experiment_each_kick_ends_a_run() {
    for pauses in [false, true] {
        for (name, program) in [("works", Program::Spin), ("sleeps", Program::Idle)] {
            let m = Machine::new(4);
            m.while_running(program, |stops| {
                let (start, mut lost, mut round) = (Instant::now(), 0, 0u64);
                while start.elapsed() < Duration::from_secs(6) && lost < 3 {
                    round += 1;
                    for (cpu, stops) in stops.iter().enumerate() {
                        if pauses {
                            let (from, ticks) =
                                (now(), round.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 54);
                            while now() - from < ticks {}
                        }
                        let (before, asked) = (stops.load(SeqCst), Instant::now());
                        m.vm.kick(CpuId(cpu as u32));
                        while stops.load(SeqCst) == before {
                            std::hint::spin_loop();
                            if asked.elapsed() > Duration::from_secs(3) {
                                lost += 1;
                                println!(
                                    "KICK LOST {name} pauses {pauses} round {round} cpu {cpu}"
                                );
                                println!("{}", carrick_hvf::watch::says(4));
                                m.vm.kick(CpuId(cpu as u32));
                                break;
                            }
                        }
                    }
                }
                println!("KICKS {name} pauses {pauses}: {round} rounds of 4, lost {lost}");
            });
        }
    }
}

/// How a WFI ends, and how the CPU comes out. For measuring only.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Meets {
    /// From the host, with `Backend::interrupt`.
    Host,
    /// Its own.
    Alarm,
    /// From another CPU.
    Ipi,
    /// It rings the host's bell again and again, and never sleeps.
    Ring,
}
/// For measuring only: one thread has an interrupt come and sends an exit, from 40 us before it to 40 us after it, in steps of 42 ns. The
/// interrupt has to arrive, and the exit has to end one run, whichever comes first. As a look and as a kick.
#[test]
fn experiment_an_exit_meets_something() {
    /// In ticks of 24 MHz: 40 us.
    const REACH: u64 = 960;
    for meets in [Meets::Ring, Meets::Host, Meets::Alarm, Meets::Ipi] {
        for kicks in [false, true] {
            let (cpus, begins, up) = match meets {
                Meets::Ring => (1, Program::Ring.start(), DATA),
                Meets::Host => (1, Program::Idle.start(), DATA + 0x200),
                Meets::Alarm => (1, At::Alarm.place(), DATA),
                Meets::Ipi => (2, At::Ipi.place(), DATA + 0x48),
            };
            let m = with_programs(Machine::new(cpus));
            m.set(DATA + 0x18, 6000);
            let entry = |CpuId(cpu)| m.entry(if cpu == 0 { begins } else { At::Sends.place() });
            m.while_each_runs(entry, |stops| {
                until("CPU 0 never came up", || m.get(up) > 0);
                let watch = carrick_hvf::watch::one(0);
                let within = |time, so: &dyn Fn() -> bool| {
                    let from = Instant::now();
                    while !so() && from.elapsed() < time {
                        std::hint::spin_loop()
                    }
                    so()
                };
                let second = Duration::from_secs(1);
                let (start, mut round, mut lost) = (Instant::now(), 0u64, vec![]);
                while start.elapsed() < Duration::from_secs(10) && lost.len() < 6 {
                    round += 1;
                    let off = (round.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) % (2 * REACH);
                    let (taken, stopped) = (m.get(DATA), stops[0].load(SeqCst));
                    let heard = Arc::new(Heard::default());
                    let to: Arc<dyn Sees> = heard.clone();
                    let exit = || {
                        if kicks {
                            m.vm.kick(CpuId(0))
                        } else {
                            m.vm.ask(CpuId(0), &to)
                        }
                    };
                    let wait = |ticks| {
                        let from = now();
                        while now() - from < ticks {}
                    };
                    let comes = || match meets {
                        Meets::Host => m.vm.interrupt(CpuId(0)),
                        Meets::Ipi => m.set(DATA + 0x40, round),
                        Meets::Alarm | Meets::Ring => {}
                    };
                    if meets == Meets::Alarm {
                        // The next one that is far enough away.
                        let mut due = 0;
                        until("no alarm", || {
                            due = m.get(DATA + 8);
                            due > m.vm.now().0 + REACH + 480
                        });
                        until("the clock stands", || m.vm.now().0 + REACH >= due + off);
                        exit()
                    } else if off < REACH {
                        exit();
                        wait(REACH - off);
                        comes()
                    } else {
                        comes();
                        wait(off - REACH);
                        exit()
                    }
                    let came = || match kicks {
                        true => stops[0].load(SeqCst) > stopped,
                        false => !heard.0.lock().unwrap().is_empty(),
                    };
                    let arrives = within(second, &|| m.get(DATA) > taken);
                    if !within(second, &came) {
                        let us = (off as f64 - REACH as f64) / 24.0;
                        println!("LOST {meets:?} kicks {kicks} round {round}: exit {us:+.2} us after the interrupt, which arrived: {arrives}");
                        println!("  {}", watch.around_the_exit());
                        // What brings it out? By turns first an interrupt, or first another exit.
                        if meets == Meets::Host && lost.len() % 2 == 0 {
                            m.vm.interrupt(CpuId(0));
                            println!("  after one more interrupt it came: {}", within(second / 4, &came));
                        }
                        m.vm.come_out(CpuId(0));
                        println!("  after one more exit: {}", within(second, &came));
                        lost.push(us)
                    } else {
                        assert!(arrives, "AN INTERRUPT GOT LOST");
                    }
                    wait(480) // back to sleep
                }
                println!("MEETS {meets:?} kicks {kicks}: {round} rounds, lost {}: {lost:.2?}", lost.len());
            });
        }
    }
}
