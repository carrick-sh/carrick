//! The whole kernel on the fake CPU: its scheduler, its clocks and its idle check, with real threads.
use carrick_arch::{Arch, CpuId, Frame, HaltCode, PAGE, Pages, Ticks};
use carrick_kernel::{
    AllIdle, Ask, Cx, Exiting, Finding, Kernel, Kill, Kinds, LastOut, Launch, Personality, Process,
    ProcessRole, Real, Roles, StallReport, ThreadRole, Trouble, run_with,
};
use carrick_ladder::{
    alone::alone,
    barrier::Barrier,
    fake_cpu::{FakeCpu, Setup, Step},
    hosted::code,
    toy::load_code,
};
use carrick_mem::{Bytes, Counted, NoMemory, Pool, Pooled, Ref, Space, Sys, as_dyn};
use carrick_sync::{Alerts, At, Current, Drain, Ended, Gate, ObjectL, State, Top, Until};
use carrick_wire::{
    Atomics, BootRecord, Count, CrashRecord, End, How, PersonalityName, StartError, TraceRing,
};
use std::{
    hint::spin_loop,
    iter,
    sync::{
        Mutex, OnceLock,
        atomic::{
            AtomicBool, AtomicU32, AtomicU64,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
    thread,
};

type Machine = Real<FakeCpu>;
const NAME: PersonalityName = PersonalityName::of(b"hosted");

/// What one test has its programs do, and what it looks at while all CPUs are idle.
struct Test {
    /// On the machine's first thread.
    first: fn(&mut Row<'_, '_, '_>),
    /// On a program's own thread, before anything else.
    begins: fn(&mut Cx<'_, Machine>),
    /// On a program's own thread, until it says why it never became a program. The payload is its number.
    program: fn(&mut Cx<'_, Machine>, u8) -> Result<(), StartError>,
    /// What a program's calls do.
    call: fn(&mut Cx<'_, Machine>),
    audit: fn(),
    cpus: u32,
}
/// What most tests have in common.
const PLAIN: Test = Test {
    first: |_| {},
    begins: |_| {},
    program: |_, _| Err(StartError::BadProgram),
    call: |_| unreachable!("no program ever loads"),
    audit: || {},
    cpus: 2,
};
static TEST: OnceLock<Test> = OnceLock::new();
fn test() -> &'static Test {
    TEST.get().expect("each test begins with `runs`")
}
/// The first thread has come to its end.
static OVER: AtomicBool = AtomicBool::new(false);

struct Row<'a, 'b, 'c> {
    at: &'a mut At<'b, Top>,
    me: &'a Current<'c, Machine>,
    kernel: &'static Kernel<Machine>,
}
impl Row<'_, '_, '_> {
    fn launch(&mut self, number: u8) -> Ref<Process<Machine>> {
        let what = Launch {
            personality: NAME,
            payload: Bytes::new(self.at, &[number])
                .and_then(|payload| payload.share(self.at))
                .expect("room"),
            stdio: [None, None, None],
            image: None,
        };
        self.kernel.launch(self.at, what).expect("a program")
    }
    fn end_of(&mut self, process: &Process<Machine>) -> End {
        let end = process.closed(self.at, self.me, Until::default());
        end.expect("nobody kills the first thread")
    }
}

/// Runs the kernel with these, until its first thread is done and nobody has anything to do.
fn runs(name: &str, it: Test) {
    runs_with_ram(name, 16 << 20, it)
}
fn runs_with_ram(name: &str, ram: u64, it: Test) {
    alone(name, || {
        let cpus = it.cpus;
        assert!(TEST.set(it).is_ok(), "one test in a process");
        let setup = Setup {
            cpus,
            ram,
            drain: |_| unreachable!("the kernel has its own"),
        };
        let (code, _) = FakeCpu::boot(setup, |record, cpu| {
            RECORD.get_or_init(|| record);
            run_with::<FakeCpu>(record, cpu, add, first, quiet)
        });
        assert_eq!(code, HaltCode::DONE, "{}", last_words());
    })
}
/// What any CPU has left in its crash record.
fn last_words() -> String {
    let mut said = String::new();
    for one in each_cpus::<CrashRecord>(|record| record.crash) {
        let text = one.text.iter().take(one.text_len.load(Acquire) as usize);
        said.extend(text.map(|byte| char::from(byte.load(Relaxed))))
    }
    said
}
fn add(kinds: &mut Kinds<Machine>, at: &mut At<'_, Top>) -> Result<(), NoMemory> {
    kinds.add(
        at,
        Hosted {
            threads: Pool::new::<Machine>(),
            processes: Pool::new::<Machine>(),
        },
    )
}
fn first(at: &mut At<'_, Top>, me: &Current<'_, Machine>, kernel: &'static Kernel<Machine>) {
    (test().first)(&mut Row { at, me, kernel });
    OVER.store(true, Release)
}
fn quiet(_: &mut AllIdle<'_, Machine>) {
    assert!(
        OVER.load(Acquire),
        "every thread sleeps, and the test isn't over"
    );
    for (what, made, gone) in [
        ("frames", Count::FrameOut, Count::FrameBack),
        ("pieces of the heap", Count::PieceOut, Count::PieceBack),
        ("kernel stacks", Count::StackOut, Count::StackBack),
    ] {
        let left = total(made) - total(gone);
        assert!(left == 0, "{left} {what} never came back");
    }
}
static RECORD: OnceLock<&'static BootRecord> = OnceLock::new();
/// One for each CPU, and `at` is where the loader put the first.
fn each_cpus<T: Atomics + 'static>(at: fn(&BootRecord) -> u64) -> impl Iterator<Item = &'static T> {
    let record = RECORD.get().expect("the machine has started");
    let all = FakeCpu::window(Frame(at(record) / PAGE as u64)).cast::<T>();
    // SAFETY: the loader made one for each CPU, on whole pages, and all their uses are atomic.
    (0..record.cpus as usize).map(move |cpu| unsafe { all.add(cpu).as_ref() })
}
/// Over all CPUs.
fn total(what: Count) -> u64 {
    let rings = each_cpus::<TraceRing>(|record| record.trace);
    rings
        .map(|ring| ring.counts[what as usize].load(Relaxed))
        .sum()
}

/// Most of its programs do everything while they load.
struct Hosted {
    threads: Pool<Role>,
    processes: Pool<Role>,
}
impl Personality<Machine> for Hosted {
    fn name(&self) -> PersonalityName {
        NAME
    }
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        _: &Launch<Machine>,
    ) -> Result<Roles<Machine>, StartError> {
        let process = Ref::new(at, &self.processes, Role)?;
        let thread = Ref::new(at, &self.threads, Role)?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<Machine>),
            thread: as_dyn!(thread, dyn ThreadRole<Machine>),
        })
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        (test().audit)();
        Ok(())
    }
}
struct Role;
impl Pooled for Role {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ThreadRole<Machine> for Role {
    fn begins(&self, cx: &mut Cx<'_, Machine>) {
        (test().begins)(cx)
    }
    fn load(&self, cx: &mut Cx<'_, Machine>, what: &Launch<Machine>) -> Result<(), StartError> {
        (test().program)(cx, what.payload[0])
    }
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        (test().call)(cx)
    }
    fn trouble(&self, _: &mut Cx<'_, Machine>, _: Trouble) {
        unreachable!("no program makes a mistake")
    }
    fn attention(&self, _: &mut Cx<'_, Machine>, _: Alerts) {
        unreachable!("nobody posts one")
    }
    fn ending(&self, _: &mut Exiting<'_, Machine>) {}
}
impl ProcessRole<Machine> for Role {
    fn ending(&self, _: &mut LastOut<'_, Machine>, _: End) {}
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, _: &mut StallReport) {}
}

struct Never;
impl State for Never {
    type Want = ();
    type Got = ();
    const NAME: &'static str = "something that never comes";
    fn ready(&self, _: &()) -> bool {
        false
    }
    fn take(&mut self, _: &()) {}
}
fn sleep_until(at: &mut At<'_, Top>, me: &Current<'_, Machine>, when: u64) {
    let never = Gate::<Never, ObjectL, Machine>::new(Never);
    let until = Until {
        deadline: Some(Ticks(when)),
        accept: Alerts::NONE,
    };
    assert!(matches!(
        never.wait(at, me, (), until),
        Err(Ended::TimedOut)
    ));
}

/// Whose turn it is to pass it on.
struct Token(u8);
impl State for Token {
    type Want = u8;
    type Got = ();
    const NAME: &'static str = "the token";
    fn ready(&self, who: &u8) -> bool {
        self.0 == *who
    }
    fn take(&mut self, who: &u8) {
        self.0 = 1 - who
    }
}
fn token() -> &'static Gate<Token, ObjectL, Machine> {
    static TOKEN: OnceLock<Gate<Token, ObjectL, Machine>> = OnceLock::new();
    TOKEN.get_or_init(|| Gate::new(Token(0)))
}

/// Two threads take turns, on whichever CPU is free. Under Miri a thread's registers are plain memory, so a CPU
/// that goes on with one too early is a data race.
#[test]
fn a_thread_is_whole_on_the_next_cpu() {
    const TURNS: usize = if cfg!(miri) { 4 } else { 20_000 };
    static BEEN_ON: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
    let it = Test {
        first: |row| {
            let all = [0, 1].map(|n| row.launch(n));
            all.iter().for_each(|process| _ = row.end_of(process));
            let been = BEEN_ON.each_ref().map(|cpus| cpus.load(Relaxed));
            println!("the threads were on CPUs {been:?}, a bit for each");
        },
        program: |cx, who| {
            for turn in 0..TURNS {
                let mine = [turn, usize::from(who)];
                let got = token().wait(&mut cx.at, &cx.me, who, Until::default());
                got.expect("nobody kills it");
                assert_eq!(mine, [turn, usize::from(who)], "a thread isn't whole");
                BEEN_ON[usize::from(who)].fetch_or(1 << FakeCpu::cpu().id.0, Relaxed);
            }
            Err(StartError::BadProgram)
        },
        ..PLAIN
    };
    runs("a_thread_is_whole_on_the_next_cpu", it)
}

/// One CPU. A program's call wakes a thread of the kernel's own, and that one gets the CPU before the program goes on.
/// No interrupt comes, and no answer of the host.
#[test]
fn a_call_wakes_the_kernels_own_thread() {
    const CALLS: u64 = if cfg!(miri) { 3 } else { 1_000 };
    const EXITED: End = End {
        how: How::Exited,
        code: 0,
    };
    /// How many calls the thread has heard of.
    static HEARD: AtomicU64 = AtomicU64::new(0);
    static CALLED: AtomicU64 = AtomicU64::new(0);
    let it = Test {
        first: |row| {
            let process = row.launch(0);
            for n in 1..=CALLS {
                let got = token().wait(row.at, row.me, 1, Until::default());
                got.expect("nobody kills it");
                HEARD.store(n, Relaxed)
            }
            assert_eq!(row.end_of(&process), EXITED);
            assert_eq!(CALLED.load(Relaxed), CALLS)
        },
        program: |cx, _| {
            let [call, back] = [
                Step::Call([0; 3]),
                Step::Repeat {
                    back: 1,
                    times: CALLS,
                },
            ];
            load_code(cx, &code(&[call, back]))
        },
        call: |cx| {
            let before = CALLED.load(Relaxed);
            assert_eq!(
                HEARD.load(Relaxed),
                before,
                "the kernel's own thread waits for a program"
            );
            if before == CALLS {
                return cx.end_process(EXITED);
            }
            CALLED.store(before + 1, Relaxed);
            let got = token().wait(&mut cx.at, &cx.me, 0, Until::default());
            got.expect("nobody kills it")
        },
        cpus: 1,
        ..PLAIN
    };
    runs("a_call_wakes_the_kernels_own_thread", it)
}

/// Both CPUs sleep until the same moment, and whichever went to sleep last looks at everything just then.
///
/// That moment never comes by itself. The one that looks makes it come, so they meet in each round, however busy the host is.
#[test]
fn a_cpu_that_wakes_waits_for_the_one_that_looks() {
    const ROUNDS: u32 = if cfg!(miri) { 3 } else { 100 };
    const AN_HOUR: u64 = 3_600 * FakeCpu::HZ;
    /// For so long the one that looks gives the other one time to leave too early.
    const STAYS_FOR: u64 = if cfg!(miri) { 20_000_000 } else { 300_000 };
    const BOTH: u32 = 0b11;
    static WAKES: AtomicU64 = AtomicU64::new(0);
    /// The CPUs on which somebody is on its way to sleep until then, a bit for each. Nobody sleeps for anything else on that
    /// way, so once all CPUs are idle, these have their alarms.
    static GOING: AtomicU32 = AtomicU32::new(0);
    static LOOKING: AtomicBool = AtomicBool::new(false);
    static MET: AtomicU32 = AtomicU32::new(0);
    fn sleep_together(at: &mut At<'_, Top>, me: &Current<'_, Machine>, sets_the_time: bool) {
        meet(at, me);
        if sets_the_time {
            WAKES.store(FakeCpu::now().0 + AN_HOUR, Relaxed)
        }
        meet(at, me);
        GOING.fetch_or(1 << FakeCpu::cpu().id.0, Relaxed);
        sleep_until(at, me, WAKES.load(Relaxed));
        assert!(!LOOKING.load(Acquire), "{STAYS}")
    }
    let it = Test {
        first: |row| {
            let other = row.launch(0);
            (0..ROUNDS).for_each(|_| sleep_together(row.at, row.me, true));
            row.end_of(&other);
            assert_eq!(MET.load(Relaxed), ROUNDS, "how often they met")
        },
        program: |cx, _| {
            (0..ROUNDS).for_each(|_| sleep_together(&mut cx.at, &cx.me, false));
            Err(StartError::BadProgram)
        },
        audit: || {
            if GOING.load(Relaxed) != BOTH {
                return;
            }
            GOING.store(0, Relaxed);
            LOOKING.store(true, Release);
            FakeCpu::skip_to(Ticks(WAKES.load(Relaxed)));
            while (0..2).any(|cpu| FakeCpu::sleeps(CpuId(cpu))) {
                thread::yield_now()
            }
            let ends = FakeCpu::now().0 + STAYS_FOR;
            while FakeCpu::now().0 < ends {
                thread::yield_now()
            }
            MET.fetch_add(1, Relaxed);
            LOOKING.store(false, Release)
        },
        ..PLAIN
    };
    runs("a_cpu_that_wakes_waits_for_the_one_that_looks", it)
}
const STAYS: &str = "a CPU has left, and another one looks at everything";

/// One CPU's alarm rings, and just then the other one goes to sleep, as the last. The first has woken, but hasn't
/// said so. It may have seen that nobody looks at anything yet. So it has to look again when it says so.
///
/// **This proves the rule only with the planted mistake,** which waits between the two looks until a check has begun.
/// Nothing holds a CPU up there otherwise. If somebody really takes the second look away, that goes unnoticed about
/// every other time. And how often a check begins just as a CPU wakes is up to the host, so this only prints it.
///
/// Not for Miri: there they never met in the few rounds that it has time for.
#[test]
fn a_cpu_wakes_just_as_the_last_one_goes_to_sleep() {
    /// Half of them are for a CPU that takes long to say so.
    const ROUNDS: u32 = 200;
    const SOON: u64 = FakeCpu::HZ / 10_000;
    static MET: AtomicU32 = AtomicU32::new(0);
    /// Which CPU the program sleeps on, and until when.
    static SLEEPS_ON: AtomicU32 = AtomicU32::new(0);
    static WAKES: AtomicU64 = AtomicU64::new(0);
    static LOOKING: AtomicBool = AtomicBool::new(false);
    fn has_woken() -> bool {
        FakeCpu::now().0 >= WAKES.load(Relaxed) && !FakeCpu::sleeps(CpuId(SLEEPS_ON.load(Relaxed)))
    }
    let it = Test {
        first: |row| {
            let other = row.launch(0);
            for round in 0..ROUNDS {
                meet(row.at, row.me);
                meet(row.at, row.me);
                // By turns, as soon as the other CPU has woken, and at any moment up to 0.2 ms after its alarm.
                let sleeps_at =
                    WAKES.load(Relaxed) + u64::from(round / 2 % 100) * FakeCpu::HZ / 500_000;
                while if round % 2 == 0 {
                    !has_woken()
                } else {
                    FakeCpu::now().0 < sleeps_at
                } {
                    thread::yield_now()
                }
                let got = token().wait(row.at, row.me, 1, Until::default());
                got.expect("nobody kills it")
            }
            row.end_of(&other);
            let met = MET.load(Relaxed);
            println!("a check began {met} times of {ROUNDS} just as a CPU woke");
        },
        program: |cx, _| {
            for _ in 0..ROUNDS {
                meet(&mut cx.at, &cx.me);
                SLEEPS_ON.store(FakeCpu::cpu().id.0, Relaxed);
                WAKES.store(FakeCpu::now().0 + SOON, Relaxed);
                meet(&mut cx.at, &cx.me);
                sleep_until(&mut cx.at, &cx.me, WAKES.load(Relaxed));
                assert!(!LOOKING.load(Acquire), "{STAYS}");
                let got = token().wait(&mut cx.at, &cx.me, 0, Until::default());
                got.expect("nobody kills it")
            }
            Err(StartError::BadProgram)
        },
        audit: || {
            if has_woken() {
                LOOKING.store(true, Release);
                MET.fetch_add(1, Relaxed);
                // Long enough for the other CPU to go on.
                let ends = FakeCpu::now().0 + FakeCpu::HZ / 2_000;
                while FakeCpu::now().0 < ends {
                    thread::yield_now()
                }
                LOOKING.store(false, Release)
            }
        },
        ..PLAIN
    };
    runs("a_cpu_wakes_just_as_the_last_one_goes_to_sleep", it)
}

/// A thread kills a program that is just about to end by itself. Whoever comes first, it ends once, and `quiet`
/// sees that nothing is left of it.
///
/// By turns, the kill comes first, then the program's own end, and then nobody knows. And by turns, it exits, or its
/// load fails. A kill that comes first hides why a load fails, so there only an exit could still win.
#[test]
fn a_kill_meets_a_programs_own_end() {
    const ROUNDS: u32 = if cfg!(miri) { 6 } else { 3_000 };
    const KILLED: End = End {
        how: How::Killed,
        code: 0,
    };
    const ITS_OWN: End = End {
        how: How::OutOfMemory,
        code: 0,
    };
    const FIRST: &str = "the first one to end it hasn't won";
    /// Which round the program is in, and up to which one it has been killed.
    static ROUND: AtomicU32 = AtomicU32::new(0);
    static KILLED_IN: AtomicU32 = AtomicU32::new(0);
    /// Each side is late by turns, by less and less.
    static LATE: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
    fn late(who: usize) {
        (0..LATE[who].load(Relaxed)).for_each(|_| spin_loop())
    }
    let it = Test {
        first: |row| {
            let mut ends = [0, 0];
            for n in 1..=ROUNDS {
                ROUND.store(n, Relaxed);
                let less = (ROUNDS - n) * 3_000 / ROUNDS;
                LATE[n as usize % 2].store(less, Relaxed);
                LATE[1 - n as usize % 2].store(0, Relaxed);
                let process = row.launch(0);
                if n % 3 == 1 {
                    assert_eq!(row.end_of(&process), ITS_OWN, "{FIRST}")
                } else {
                    meet(row.at, row.me);
                    late(0)
                }
                process.end(row.at, Kill::Asked);
                KILLED_IN.store(n, Release);
                let end = row.end_of(&process);
                match n % 3 {
                    0 => assert_eq!(end, KILLED, "{FIRST}"),
                    1 => assert_eq!(end, ITS_OWN, "it has ended twice"),
                    _ if end == KILLED => ends[0] += 1,
                    _ if end == ITS_OWN => ends[1] += 1,
                    _ => panic!("nobody ends it like that: {end:?}"),
                }
            }
            println!(
                "when nobody knew, the kill came first {} times, and last {}",
                ends[0], ends[1]
            );
        },
        program: |cx, _| {
            let n = ROUND.load(Relaxed);
            match n % 3 {
                0 => {
                    meet(&mut cx.at, &cx.me);
                    while KILLED_IN.load(Acquire) != n {
                        thread::yield_now()
                    }
                }
                1 => {}
                _ => {
                    meet(&mut cx.at, &cx.me);
                    late(1)
                }
            }
            // Not in step with who is late.
            if n % 4 >= 2 {
                cx.end_process(ITS_OWN)
            }
            Err(StartError::NoMemory)
        },
        ..PLAIN
    };
    runs("a_kill_meets_a_programs_own_end", it)
}

/// A program waits while it loads, as for a file that the host still has to bring. Somebody else finds it through what its role has
/// heard, and ends it.
#[test]
fn a_program_that_loads_can_be_found() {
    static KNOWN: Mutex<Option<Ref<Process<Machine>>>> = Mutex::new(None);
    let it = Test {
        first: |row| {
            let process = row.launch(0);
            let got = token().wait(row.at, row.me, 1, Until::default());
            got.expect("nobody kills it");
            let known = KNOWN.lock().expect("no panic").take();
            let known = known.expect("nobody knows of a program that loads");
            known.end(row.at, Kill::Asked);
            let killed = End {
                how: How::Killed,
                code: 0,
            };
            assert_eq!(row.end_of(&process), killed)
        },
        begins: |cx| {
            let me = cx.process().clone();
            *KNOWN.lock().expect("no panic") = Some(me)
        },
        program: |cx, _| {
            let got = token().wait(&mut cx.at, &cx.me, 0, Until::default());
            got.expect("nobody has killed it yet");
            let never = Gate::<Never, ObjectL, Machine>::new(Never);
            let ended = never.wait(&mut cx.at, &cx.me, (), Until::default());
            assert!(matches!(ended, Err(Ended::Killed(_))), "it goes on");
            Err(StartError::BadProgram)
        },
        ..PLAIN
    };
    runs("a_program_that_loads_can_be_found", it)
}

/// A program has been on a CPU, which now runs a thread of the kernel's own. That one has no program, so the CPU has let go of the
/// program's space, and doesn't look into its tables any more. The program goes on at the other CPU and becomes another one there.
/// The old space goes at once, though the first CPU is still busy. Otherwise its memory would be on nobody's way back, and
/// whoever needs some would find none (#4964).
///
/// The fake CPU stops everything if a space goes that a CPU still has.
#[test]
fn an_old_space_goes_beside_a_busy_cpu() {
    const ROUNDS: u32 = if cfg!(miri) { 2 } else { 500 };
    const KEEPS_ITS_CPU: u8 = 0;
    const MOVES: u8 = 1;
    /// What has happened in this round. A CPU that comes too early waits.
    static STEP: AtomicU32 = AtomicU32::new(0);
    const KEPT: u32 = 1;
    const MAY_GO: u32 = 2;
    const CHANGED: u32 = 3;
    /// The program's first CPU.
    static WAS_ON: AtomicU32 = AtomicU32::new(0);
    static MET: AtomicU32 = AtomicU32::new(0);
    fn until(done: impl Fn() -> bool, why: &str) {
        let too_late = FakeCpu::now().0 + 10 * FakeCpu::HZ;
        while !done() {
            assert!(FakeCpu::now().0 < too_late, "{why}");
            thread::yield_now()
        }
    }
    fn comes(step: u32) {
        until(|| STEP.load(Acquire) == step, "the other CPU never came")
    }
    fn frames() -> u64 {
        total(Count::FrameOut) - total(Count::FrameBack)
    }
    let it = Test {
        first: |row| {
            for _ in 0..ROUNDS {
                STEP.store(0, Relaxed);
                let keeper = row.launch(KEEPS_ITS_CPU);
                comes(KEPT);
                let moves = row.launch(MOVES);
                let got = token().wait(row.at, row.me, 1, Until::default());
                got.expect("nobody kills it");
                assert_eq!(FakeCpu::cpu().id.0, WAS_ON.load(Relaxed), "another CPU");
                STEP.store(MAY_GO, Release);
                comes(CHANGED);
                row.end_of(&moves);
                row.end_of(&keeper);
            }
            assert_eq!(MET.load(Relaxed), ROUNDS, "how often the old one went")
        },
        program: |cx, who| {
            if who == KEEPS_ITS_CPU {
                STEP.store(KEPT, Release);
                comes(MAY_GO);
                return Err(StartError::BadProgram);
            }
            let here = FakeCpu::cpu().id.0;
            WAS_ON.store(here, Relaxed);
            let got = token().wait(&mut cx.at, &cx.me, 0, Until::default());
            got.expect("nobody kills it");
            // The first thread can run now, and takes this CPU. The other one is free once the keeper has gone.
            cx.give_way();
            assert_ne!(FakeCpu::cpu().id.0, here, "it's still on its first CPU");
            cx.breathe().expect("nobody kills it");
            let before = frames();
            let new = Space::new(&mut cx.at).expect("room");
            let sole = cx.narrow().expect("nobody kills it");
            let old = cx.commit_space(&sole, new);
            cx.reopen(sole);
            old.release(&mut cx.at);
            cx.breathe().expect("nobody kills it");
            assert_eq!(
                frames(),
                before,
                "the old space stays, and only a CPU has it"
            );
            MET.fetch_add(1, Relaxed);
            STEP.store(CHANGED, Release);
            Err(StartError::BadProgram)
        },
        ..PLAIN
    };
    runs("an_old_space_goes_beside_a_busy_cpu", it)
}

/// One CPU, and another program is ready the whole time. Whoever waits for memory loses its CPU, and may have a turn that others wait
/// for. So it goes on before that program, which may compute for ever. But that's for this one wait: when it gives way, it's the other
/// one's turn.
#[test]
fn whoever_waited_for_memory_goes_on_first() {
    const WANTS: u8 = 0;
    const COMPUTES: u8 = 1;
    static RAN: AtomicBool = AtomicBool::new(false);
    let it = Test {
        first: |row| {
            let both = [WANTS, COMPUTES].map(|who| row.launch(who));
            both.iter().for_each(|one| _ = row.end_of(one))
        },
        program: |cx, who| {
            if who == COMPUTES {
                RAN.store(true, Relaxed);
                return Err(StartError::BadProgram);
            }
            let frames = &Machine::memory().frames;
            let mut all: Vec<_> = iter::from_fn(|| frames.take(&mut cx.at).ok()).collect();
            assert!(!RAN.load(Relaxed), "the other program came first");
            drop(all.pop());
            let frame = frames.take(&mut cx.at);
            assert!(frame.is_ok(), "no memory, and some was on its own list");
            let ran = RAN.load(Relaxed);
            assert!(!ran, "a program ran before whoever had its memory");
            drop((frame, all));
            cx.give_way();
            let ran = RAN.load(Relaxed);
            assert!(ran, "it gives way, and no other program runs");
            Err(StartError::BadProgram)
        },
        cpus: 1,
        ..PLAIN
    };
    runs("whoever_waited_for_memory_goes_on_first", it)
}

/// An idle CPU filling stock yields to a ready thread after at most one stock step.
#[test]
fn a_ready_program_does_not_wait_for_stock() {
    const WORKER: u8 = 0;
    const KEEPER: u8 = 1;
    struct Go(bool);
    impl State for Go {
        type Want = ();
        type Got = ();
        const NAME: &'static str = "go";
        fn ready(&self, _: &()) -> bool {
            self.0
        }
        fn take(&mut self, _: &()) {
            self.0 = false;
        }
    }
    fn go() -> &'static Gate<Go, ObjectL, Machine> {
        static GO: OnceLock<Gate<Go, ObjectL, Machine>> = OnceLock::new();
        GO.get_or_init(|| Gate::new(Go(false)))
    }
    static WORKER_RAN: AtomicBool = AtomicBool::new(false);
    static WORKER_STEPS: AtomicU64 = AtomicU64::new(0);
    static KEEPER_RUNNING: AtomicBool = AtomicBool::new(false);
    static RELEASE_KEEPER: AtomicBool = AtomicBool::new(false);
    static IN_TOUCH: AtomicBool = AtomicBool::new(false);
    static RESUME_TOUCH: AtomicBool = AtomicBool::new(false);
    fn wait_for(mut done: impl FnMut() -> bool, why: &str) {
        let too_late = FakeCpu::now().0 + 10 * FakeCpu::HZ;
        while !done() {
            assert!(FakeCpu::now().0 < too_late, "{why}");
            thread::yield_now();
        }
    }
    let it = Test {
        first: |row| {
            let frames = &Machine::memory().frames;
            let mut other = CpuId(1 - FakeCpu::cpu().id.0);
            wait_for(
                || !frames.stock_stats(&mut row.at.lend()).filling && FakeCpu::sleeps(other),
                "idle CPU never finished filling initial stock",
            );
            let initial = frames.stock_stats(&mut row.at.lend());
            assert!(
                initial.steps.0 > 0
                    && initial.stocked.0 > 0
                    && initial.ready.0 + FakeCpu::STOCK_STEP.0 > initial.target.0,
                "initial stock did not fill: {initial:?}"
            );
            let mut held: Vec<Counted<Machine>> = Vec::new();
            for _ in 0..2 {
                WORKER_RAN.store(false, Relaxed);
                KEEPER_RUNNING.store(false, Relaxed);
                RELEASE_KEEPER.store(false, Relaxed);
                IN_TOUCH.store(false, Relaxed);
                RESUME_TOUCH.store(false, Relaxed);
                let worker = row.launch(WORKER);
                wait_for(|| FakeCpu::sleeps(other), "worker did not sleep");
                let keeper = row.launch(KEEPER);
                wait_for(|| KEEPER_RUNNING.load(Acquire), "keeper did not start");
                // Drain past half target while CPU 1 is held by `keeper`, queueing hundreds of batches.
                let before_drain = frames.stock_stats(&mut row.at.lend());
                let chunk = before_drain
                    .ready
                    .0
                    .saturating_sub(before_drain.target.0 / 2)
                    + FakeCpu::STOCK_STEP.0 * 8;
                for _ in 0..chunk {
                    held.push(frames.take(row.at).expect("frame"));
                }
                let before_release = frames.stock_stats(&mut row.at.lend());
                assert!(before_release.filling, "drain did not start refill");
                // Claim one probe batch to learn the exact virgin frame CPU 1 will claim next,
                // then arm a one-shot hook to pause CPU 1 inside `UntouchedBatch::touch` (outside
                // all locks) so queuing `worker` deterministically meets an active stock fill.
                let probe = frames
                    .claim_stock(&mut row.at.lend())
                    .expect("probe stock batch");
                assert_eq!(probe.pages(), FakeCpu::STOCK_STEP);
                let next_batch =
                    carrick_arch::Frame(probe.first().0 - FakeCpu::STOCK_STEP.0 as u64);
                let touched = probe.touch();
                frames.commit_stock(&mut row.at.lend(), touched);
                FakeCpu::on_window_once(other, next_batch, || {
                    IN_TOUCH.store(true, Release);
                    while !RESUME_TOUCH.load(Acquire) {
                        thread::yield_now();
                    }
                });
                RELEASE_KEEPER.store(true, Release);
                wait_for(
                    || IN_TOUCH.load(Acquire),
                    "idle CPU never paused inside stock touch after keeper left",
                );
                // Queue `worker` while CPU 1 is mid-touch with hundreds of batches still to fill.
                go().with(row.at, |g, _| g.0 = true);
                let at_queue = frames.stock_stats(&mut row.at.lend());
                assert!(
                    at_queue.filling,
                    "stock must still be filling while CPU 1 is paused mid-touch"
                );
                RESUME_TOUCH.store(true, Release);
                // Keep CPU 0 busy spinning so only CPU 1 can run `worker`.
                wait_for(
                    || WORKER_RAN.load(Acquire),
                    "worker never ran while CPU 0 stayed busy",
                );
                let when_ran = WORKER_STEPS.load(Acquire);
                assert!(
                    when_ran <= at_queue.steps.0 + 1,
                    "a ready thread waited for stock: {when_ran} steps when it ran vs {} when queued",
                    at_queue.steps.0
                );
                row.end_of(&worker);
                row.end_of(&keeper);
                other = CpuId(1 - FakeCpu::cpu().id.0);
                wait_for(
                    || !frames.stock_stats(&mut row.at.lend()).filling && FakeCpu::sleeps(other),
                    "idle CPU never finished refill after worker",
                );
            }
            drop(held);
        },
        program: |cx, who| {
            if who == KEEPER {
                KEEPER_RUNNING.store(true, Release);
                while !RELEASE_KEEPER.load(Acquire) {
                    thread::yield_now();
                }
                return Err(StartError::BadProgram);
            }
            go().wait(&mut cx.at, &cx.me, (), Until::default())
                .expect("nobody kills it");
            let steps = Machine::memory()
                .frames
                .stock_stats(&mut cx.at.lend())
                .steps
                .0;
            WORKER_STEPS.store(steps, Release);
            WORKER_RAN.store(true, Release);
            Err(StartError::BadProgram)
        },
        ..PLAIN
    };
    runs_with_ram("a_ready_program_does_not_wait_for_stock", 128 << 20, it)
}

/// A CPU that has checked `claim_stock` and is about to sleep must check `wants_stock` under the
/// run-queue lock so a concurrent `Rest -> Fill` transition cannot leave it asleep.
#[test]
fn a_cpu_about_to_sleep_does_not_miss_stock_work() {
    static PING_RAN: AtomicBool = AtomicBool::new(false);
    fn wait_for(mut done: impl FnMut() -> bool, secs: u64, why: &str) {
        let too_late = FakeCpu::now().0 + secs * FakeCpu::HZ;
        while !done() {
            assert!(FakeCpu::now().0 < too_late, "{why}");
            thread::yield_now();
        }
    }
    let it = Test {
        first: |row| {
            let frames = &Machine::memory().frames;
            let other = CpuId(1 - FakeCpu::cpu().id.0);
            wait_for(
                || !frames.stock_stats(&mut row.at.lend()).filling && FakeCpu::sleeps(other),
                10,
                "idle CPU never finished filling initial stock",
            );
            let before = frames.stock_stats(&mut row.at.lend());
            assert!(
                before.steps.0 > 0
                    && before.stocked.0 > 0
                    && before.ready.0 + FakeCpu::STOCK_STEP.0 > before.target.0,
                "initial stock did not fill: {before:?}"
            );
            // Drain to just above half target while CPU 1 stays asleep.
            let near_half = before.ready.0.saturating_sub(before.target.0 / 2 + 64);
            let mut held: Vec<Counted<Machine>> = Vec::with_capacity(near_half + 512);
            for _ in 0..near_half {
                held.push(frames.take(row.at).expect("frame"));
            }
            assert!(
                !frames.stock_stats(&mut row.at.lend()).filling,
                "filling began above half target"
            );
            // Wake CPU 1 with a trivial thread so it exits and heads toward `queue.sleep`.
            let ping = row.launch(0);
            wait_for(|| PING_RAN.load(Acquire), 10, "ping never ran");
            // Once `ping`'s stack is back, CPU 1 is in `Desk::next` heading for `queue.sleep`.
            wait_for(
                || total(Count::StackOut) - total(Count::StackBack) == 1,
                10,
                "ping stack never returned",
            );
            // Cross `target / 2`, triggering `Rest -> Fill` and `wake_helpers` right beside CPU 1's sleep.
            for _ in 0..256 {
                held.push(frames.take(row.at).expect("frame"));
            }
            // Keep CPU 0 busy so only CPU 1 can refill.
            wait_for(
                || !frames.stock_stats(&mut row.at.lend()).filling,
                2,
                "a CPU fell asleep while stock still wanted filling",
            );
            let after = frames.stock_stats(&mut row.at.lend());
            assert!(
                after.steps.0 > before.steps.0 && after.stocked >= Pages(1),
                "CPU 1 did not refill stock: before={before:?} after={after:?}"
            );
            row.end_of(&ping);
            drop(held);
        },
        program: |_, _| {
            PING_RAN.store(true, Release);
            Err(StartError::BadProgram)
        },
        ..PLAIN
    };
    runs_with_ram(
        "a_cpu_about_to_sleep_does_not_miss_stock_work",
        64 << 20,
        it,
    )
}

/// Returns when both threads are here, so each has a CPU.
fn meet(at: &mut At<'_, Top>, me: &Current<'_, Machine>) {
    static HERE: Barrier = Barrier::new();
    /// 0.1 ms. Miri has a clock of its own, on which a thread needs that long for a few steps.
    const MOMENT: u64 = FakeCpu::HZ / if cfg!(miri) { 10 } else { 10_000 };
    loop {
        let leaves = FakeCpu::now().0 + MOMENT;
        let stays = || {
            thread::yield_now();
            FakeCpu::now().0 < leaves
        };
        if HERE.come(2, stays) {
            return;
        }
        sleep_until(at, me, FakeCpu::now().0 + MOMENT)
    }
}
