//! The tests of `kernel/rows.rs`. The machine's first thread runs each, and launches the programs that it
//! needs. Those of the toy are machine code, from `programs/`. Those of this file's own personality do most
//! things in `load`, where a program has a thread, a process and an empty space.
use carrick_arch::{Arch, CpuId, Frame, HaltCode, KernelStack, PAGE};
use carrick_bare::Shared;
#[cfg(target_arch = "aarch64")]
use carrick_cpu_arm64::note;
#[cfg(target_arch = "x86_64")]
use carrick_cpu_x86::note;
use carrick_kernel::{
    AllIdle, Ask, Cx, Exiting, Finding, Kernel, Kinds, LastOut, Launch, Personality, Process,
    ProcessRole, Real, Roles, StallReport, ThreadRole, Trouble, drain_here, panicked, run_with,
};
use carrick_ladder::{
    kernels::ROWS,
    one_each::Cpu,
    toy::{TOY, Toy, load_code},
};
use carrick_mem::{Array, Bytes, Counted, NoMemory, Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{
    Alerts, At, Clock, Current, Drain, Ended, Gate, Node, ObjectL, Observer, Platform, State,
    Ticks, TimerL, Top, Until,
};
use carrick_wire::{
    BootRecord, Count, Cursor, ElfNote, End, How, PersonalityName, StartError, TraceRing, bytes_of,
};
use core::{
    hint::{black_box, spin_loop},
    panic::PanicInfo,
    ptr::{self, null_mut},
    sync::atomic::{
        AtomicBool, AtomicI32, AtomicPtr, AtomicU32,
        Ordering::{AcqRel, Acquire, Relaxed, Release},
    },
};

type Machine = Real<Cpu>;

/// The machine code of one of the ladder's programs.
#[cfg(target_arch = "x86_64")]
macro_rules! toy {
    ($name:literal) => {
        include_bytes!(concat!("../programs/", $name, ".x86_64.bin")) as &[u8]
    };
}
#[cfg(target_arch = "aarch64")]
macro_rules! toy {
    ($name:literal) => {
        include_bytes!(concat!("../programs/", $name, ".aarch64.bin")) as &[u8]
    };
}

static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(null_mut());
fn record() -> &'static BootRecord {
    // SAFETY: `kernel_main` stored it first of all, and nobody writes to it.
    unsafe { &*RECORD.load(Relaxed) }
}
#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(ptr::from_ref(record).cast_mut(), Relaxed);
    run_with::<Cpu>(record, cpu, add, first, quiet)
}
fn add(kinds: &mut Kinds<Machine>, at: &mut At<'_, Top>) -> Result<(), NoMemory> {
    let turn = Machine::memory().keep(at, Gate::new(Turn(0)))?;
    TURN.store(ptr::from_ref(turn).cast_mut(), Relaxed);
    kinds.add(at, Rows::new())?;
    kinds.add(at, Toy::new(round_done))
}
/// Programs take turns through this, and the first thread too.
static TURN: AtomicPtr<Gate<Turn, ObjectL, Machine>> = AtomicPtr::new(null_mut());
fn turn() -> &'static Gate<Turn, ObjectL, Machine> {
    // SAFETY: `add` stored it before there was a thread, and it stays.
    unsafe { &*TURN.load(Relaxed) }
}
/// The first thread's own number there. Programs are 0 and 1.
const FIRST: u32 = 2;
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    panicked::<Cpu>(record(), info)
}
#[used]
#[unsafe(link_section = ".note.carrick")]
static NOTE: ElfNote = note([ROW, TOY, NOBODY, NOBODY]);
const ROW: PersonalityName = PersonalityName::new("row");
const NOBODY: PersonalityName = PersonalityName::new("");

fn shared() -> &'static Shared {
    let page = Frame(Shared::at(record()).0 / PAGE as u64);
    // SAFETY: the runner put it there before any CPU ran, and all its uses are atomic.
    unsafe { Cpu::window(page).cast().as_ref() }
}
fn rounds() -> u32 {
    shared().rounds.load(Relaxed)
}
fn rounds_done() -> u32 {
    shared().out[0].load(Relaxed) as u32
}
/// One more round for whichever CPU this is.
fn round_done() {
    shared().done[Cpu::cpu().id.0 as usize].fetch_add(1, Relaxed);
    shared().out[0].fetch_add(1, Release);
}

/// The row has done all that it wanted.
static OVER: AtomicBool = AtomicBool::new(false);
fn first(at: &mut At<'_, Top>, me: &Current<'_, Machine>, kernel: &'static Kernel<Machine>) {
    let mut row = Row { at, me, kernel };
    let test = ROWS[shared().test.load(Relaxed) as usize].name;
    // The runner wants to see every CPU, and which one gets the next thread is anybody's guess.
    row.each_cpu_runs_one();
    match test {
        "each_cpu_ran_a_thread" => (1..rounds()).for_each(|_| row.each_cpu_runs_one()),
        "two_threads_pass_a_token" => row.two_threads_pass_a_token(),
        "a_load_that_fails_ends_the_process" => row.a_load_that_fails_ends_the_process(),
        "a_launch_without_memory" => row.a_launch_without_memory(),
        "a_panic_is_recorded" => row.together([Does::Panic, Does::End(StartError::BadProgram)]),
        "nothing_is_left_after_a_program" => row.nothing_is_left_after_a_program(),
        "an_idle_cpu_keeps_no_space" => row.an_idle_cpu_keeps_no_space(),
        "a_wait_ends_in_time_on_an_idle_cpu" => row.a_wait_ends_in_time_on_an_idle_cpu(),
        "an_earlier_time_moves_the_alarm" => row.an_earlier_time_moves_the_alarm(),
        "two_programs_pass_a_token" => row.two_programs_pass_a_token(),
        "a_fault_ends_only_its_program" => row.a_fault_ends_only_its_program(),
        "a_program_keeps_its_registers" => row.a_program_keeps_its_registers(),
        "a_deadline_passes_while_a_program_runs" => row.a_deadline_passes_while_a_program_runs(),
        other => panic!("{other} isn't in this kernel file"),
    }
    OVER.store(true, Release);
}
/// No thread will ever run again, so every count is exact. Every row ends here, and wants all of it back.
fn quiet(_: &mut AllIdle<'_, Machine>) -> ! {
    assert!(
        OVER.load(Acquire),
        "every thread sleeps, and the row isn't over"
    );
    for (what, made, gone) in [
        ("frames", Count::FrameOut, Count::FrameBack),
        ("objects", Count::ObjectMade, Count::ObjectEnded),
        ("kernel stacks", Count::StackOut, Count::StackBack),
    ] {
        let left = left(made, gone);
        assert!(left == 0, "{left} {what} never came back");
    }
    shared().out[2].store(total(Count::Switch), Relaxed);
    shared().out[3].store(total(Count::Wake), Relaxed);
    Cpu::halt(HaltCode::DONE)
}
/// How many are out. While other CPUs are busy, that may have changed already.
fn left(made: Count, gone: Count) -> u64 {
    // This first, or one that is made and gone meanwhile would count as minus one.
    let gone = total(gone);
    total(made) - gone
}
/// Over all CPUs.
fn total(what: Count) -> u64 {
    let rings = Cpu::window(Frame(record().trace / PAGE as u64)).cast::<TraceRing>();
    let one = |cpu| {
        // SAFETY: the loader made one for each CPU, on whole pages, and all their uses are atomic.
        let ring = unsafe { rings.add(cpu as usize).as_ref() };
        ring.counts[what as usize].load(Relaxed)
    };
    (0..record().cpus).map(one).sum()
}

struct Row<'a, 'b, 'c> {
    at: &'a mut At<'b, Top>,
    me: &'a Current<'c, Machine>,
    kernel: &'static Kernel<Machine>,
}
impl Row<'_, '_, '_> {
    fn launch(&mut self, does: Does) -> Ref<Process<Machine>> {
        let new = self.try_to_launch(ROW, bytes_of(&does.words()));
        new.unwrap_or_else(|why| panic!("no {does:?}: {why:?}"))
    }
    fn try_to_launch(
        &mut self,
        personality: PersonalityName,
        payload: &[u8],
    ) -> Result<Ref<Process<Machine>>, StartError> {
        let what = Launch {
            personality,
            payload: Bytes::new(self.at, payload)?,
            stdio: [None, None, None],
        };
        self.kernel.launch(self.at, what)
    }
    /// Launches toy programs, and says how each has ended.
    fn toys<const N: usize>(&mut self, all: [&[u8]; N]) -> [End; N] {
        let all = all.map(|code| self.try_to_launch(TOY, code).expect("a toy program"));
        // One that isn't there never passes the token on, and the others would wait for ever.
        for process in &all {
            let loaded = process.loaded(self.at, self.me, Until::default());
            let loaded = loaded.expect("nobody kills the first thread");
            loaded.expect("a toy program");
        }
        all.map(|process| self.end_of(&process))
    }
    fn end_of(&mut self, process: &Process<Machine>) -> End {
        let end = process.closed(self.at, self.me, Until::default());
        end.expect("nobody kills the first thread")
    }
    /// Launches them all, and returns once each has ended.
    fn together<const N: usize>(&mut self, all: [Does; N]) {
        let all = all.map(|does| self.launch(does));
        all.iter().for_each(|process| {
            self.end_of(process);
        })
    }
    /// Each waits on its CPU until the others are there, so no CPU can have run two of them.
    fn each_cpu_runs_one(&mut self) {
        assert_eq!(record().cpus, 2, "these rows are for two CPUs");
        self.together([Does::Meet, Does::Meet])
    }

    fn two_threads_pass_a_token(&mut self) {
        let times = rounds().div_ceil(4);
        // The first is woken just while it goes to sleep: see `AIM`.
        self.together([Does::Pass(0, times), Does::PassAwake(1, times)]);
        // Here one CPU does nearly all of it. The other wakes, and finds nothing.
        self.together([Does::Pass(0, times), Does::Pass(1, times)]);
    }
    fn a_load_that_fails_ends_the_process(&mut self) {
        for _ in 0..rounds() {
            for (why, how) in [
                (StartError::NoMemory, How::OutOfMemory),
                (StartError::BadProgram, How::Killed),
                (StartError::Killed, How::Killed),
            ] {
                let process = self.launch(Does::End(why));
                let loaded = process.loaded(self.at, self.me, Until::default());
                assert_eq!(loaded.expect("nobody kills the first thread"), Err(why));
                assert_eq!(self.end_of(&process), End { how, code: 0 });
            }
            let nobody = self.try_to_launch(NOBODY, &[]);
            assert_eq!(nobody.err(), Some(StartError::NoPersonality));
            round_done();
        }
    }
    /// It fails at one place after another, and `quiet` sees whether it has left anything behind.
    fn a_launch_without_memory(&mut self) {
        self.wait_until_alone();
        let memory = Machine::memory();
        // Spare ones too, or it would never fail at the stack, which comes last.
        let mut stacks = Array::<KernelStack, Machine>::new();
        stacks.reserve(self.at, 64).expect("room for the stacks");
        while stacks.len() < 64 {
            let stack = memory.stacks.take(self.at).expect("a stack");
            stacks.push(stack).expect("room");
        }
        let mut frames = Array::<Counted<Machine>, Machine>::new();
        let all = (record().ram_len / PAGE as u64) as usize;
        frames.reserve(self.at, all).expect("room for the frames");
        // The processes that we have let go of end here, and spare tables for the stacks come back.
        self.drain();
        while let Ok(frame) = memory.frames.take(self.at) {
            frames.push(frame).ok().expect("no more than there are");
        }
        let mut failed = 0;
        let process = loop {
            let does = Does::End(StartError::BadProgram).words();
            match self.try_to_launch(ROW, bytes_of(&does)) {
                Ok(process) => break process,
                Err(why) => assert_eq!(why, StartError::NoMemory),
            }
            failed += 1;
            frames.pop().expect("a program doesn't need them all");
            self.drain();
        };
        // For its space, for each page of its stack, and for the table that maps those.
        assert_eq!(
            failed,
            1 + KernelStack::PAGES + 1,
            "so many launches failed"
        );
        self.end_of(&process);
        while let Some(stack) = stacks.pop() {
            memory.stacks.give(&mut self.at.lend(), stack)
        }
        round_done()
    }
    /// Without sleeping. A process can be closed a moment before its thread has left its stack.
    fn wait_until_alone(&self) {
        while left(Count::StackOut, Count::StackBack) > 1 {
            spin_loop()
        }
    }
    fn drain(&mut self) {
        drain_here::<Machine>(&mut self.at.lend())
    }
    fn nothing_is_left_after_a_program(&mut self) {
        for n in 0..rounds() {
            // By turns, or a kernel that never gives a stack back would run out of memory before the end.
            if n % 2 == 0 {
                self.together([
                    Does::Pass(0, 3),
                    Does::Pass(1, 3),
                    Does::End(StartError::NoMemory),
                ]);
            } else {
                self.toys([toy!("toy_keeps"), toy!("toy_lost"), toy!("toy_keeps")]);
            }
            round_done();
        }
    }
    /// A program sleeps, and goes on elsewhere. The CPU where it slept only runs us meanwhile, and we have
    /// no space. So when it has nothing to do, it still has the program's.
    fn an_idle_cpu_keeps_no_space(&mut self) {
        loop {
            shared().out[1].fetch_add(1, Relaxed);
            let process = self.launch(Does::SleepOnce);
            self.wait_for_turn(FIRST);
            // Then it has left this CPU.
            let slept_here = SLEPT_ON.load(Relaxed) == Cpu::cpu().id.0;
            turn().with(self.at, |turn, _| turn.0 = 0);
            if slept_here {
                self.wait_until_alone();
                return round_done();
            }
            self.end_of(&process);
        }
    }
    fn wait_for_turn(&mut self, who: u32) {
        let mine = turn().wait(self.at, self.me, who, Until::default());
        mine.expect("nobody kills the first thread")
    }
    /// Nothing else is going on, so only the CPU's own alarm can wake anybody.
    fn a_wait_ends_in_time_on_an_idle_cpu(&mut self) {
        let bell = self.bell(true);
        let mut latest = 0;
        for n in 0..u64::from(rounds()) {
            // Up to 0.2 ms, and sometimes over before it begins.
            let deadline = || Ticks(Cpu::now().0 + record().counter_hz / 5_000 * (n % 16) / 15);
            // Once the thread itself waits for a time, and once an object does.
            let one = deadline();
            self.sleep_until(one);
            latest = latest.max(late(one));

            let other = deadline();
            Machine::clock().enrol(self.at, &bell, |bell: &Bell| &bell.node, other);
            self.wait_for_turn(FIRST);
            turn().with(self.at, |turn, _| turn.0 = 0);
            latest = latest.max(late(other));
            round_done();
        }
        shared().out[1].store(latest * 1_000_000 / record().counter_hz, Relaxed);
    }
    /// Our CPU has slept, with its alarm set for later. Then we wait there for an earlier time.
    fn an_earlier_time_moves_the_alarm(&mut self) {
        let bell = self.bell(false);
        // It keeps the other CPU, and wakes us only when ours has long been asleep.
        AIM.store(20_000, Relaxed);
        let other = self.launch(Does::PassAwake(1, rounds()));
        let after = |us: u64| Ticks(Cpu::now().0 + record().counter_hz * us / 1_000_000);
        let mut in_time = 0;
        for _ in 0..rounds() {
            let later = after(10_000);
            // This CPU's. In the first round we may change ours.
            let clock = Machine::clock();
            clock.enrol(self.at, &bell, |bell: &Bell| &bell.node, later);
            turn().with(self.at, |turn, _| turn.0 = 1);
            self.wait_for_turn(0);
            self.sleep_until(after(100));
            in_time += u32::from(Cpu::now() < later);
            clock.withdraw(self.at, &bell.node);
        }
        self.end_of(&other);
        shared().out[1].store(in_time.into(), Relaxed);
        // The host may hold a CPU up for that long, but not every other time.
        assert!(
            in_time > rounds() / 2,
            "an earlier time waited for the later alarm: only {in_time} were in time"
        );
    }
    fn sleep_until(&mut self, deadline: Ticks) {
        let never = Gate::<Never, ObjectL, Machine>::new(Never);
        let until = Until {
            deadline: Some(deadline),
            accept: Alerts::NONE,
        };
        let end = never.wait(self.at, self.me, (), until);
        assert!(matches!(end, Err(Ended::TimedOut)), "{end:?}")
    }
    fn bell(&mut self, gives_turn: bool) -> Ref<Bell> {
        let bells = Machine::memory().keep(self.at, Pool::new::<Machine>());
        let node = Node::new();
        let bell = Ref::new(self.at, bells.expect("room"), Bell { node, gives_turn });
        bell.expect("room for a bell")
    }

    fn two_programs_pass_a_token(&mut self) {
        let ends = self.toys([toy!("toy_token"); 2]);
        assert_eq!(ends, [WELL; 2], "how the programs left");
    }
    /// The other two pass a token all the while.
    fn a_fault_ends_only_its_program(&mut self) {
        while rounds_done() < rounds() {
            let ends = self.toys([
                toy!("toy_keeps"),
                toy!("toy_lost"),
                toy!("toy_undefined"),
                toy!("toy_keeps"),
            ]);
            assert_eq!(
                ends,
                [WELL, FAULTED, FAULTED, WELL],
                "how the programs left"
            );
        }
    }
    fn a_program_keeps_its_registers(&mut self) {
        while rounds_done() < rounds() {
            let ends = self.toys([toy!("toy_keeps"); 2]);
            for left in ends {
                assert_eq!(left, WELL, "a program doesn't find what it has left");
            }
        }
    }
    /// We sleep until some time, and our CPU takes a program meanwhile, which goes on until we're back. So
    /// nobody but that program's own thread could hear the alarm.
    fn a_deadline_passes_while_a_program_runs(&mut self) {
        let mut latest = 0;
        for _ in 0..rounds() {
            loop {
                shared().out[1].fetch_add(1, Relaxed);
                RUNS_ON.store(NOWHERE, Relaxed);
                let process = self.launch(Does::Calls);
                let here = Cpu::cpu().id.0;
                let deadline = Ticks(Cpu::now().0 + record().counter_hz / 2_000);
                self.sleep_until(deadline);
                let late = late(deadline);
                let there = RUNS_ON.load(Relaxed);
                turn().with(self.at, |turn, _| turn.0 = 0);
                assert_eq!(self.end_of(&process), WELL);
                turn().with(self.at, |turn, _| turn.0 = FIRST);
                // Otherwise the other CPU has taken it, and ours was idle.
                if there == here {
                    latest = latest.max(late);
                    break;
                }
            }
            round_done();
        }
        shared().out[4].store(latest * 1_000_000 / record().counter_hz, Relaxed);
    }
}
const WELL: End = End {
    how: How::Exited,
    code: 0,
};
const FAULTED: End = End {
    how: How::Faulted,
    code: 0,
};
fn late(deadline: Ticks) -> u64 {
    let now = Cpu::now();
    assert!(now >= deadline, "too early");
    now.0 - deadline.0
}
/// An object that waits for a time. Then it may give the first thread its turn.
struct Bell {
    node: Node<Clock, TimerL, Machine>,
    gives_turn: bool,
}
impl Observer<Clock> for Bell {
    type Ref = Ref<Bell>;
    fn granted(bell: &Ref<Bell>, at: &mut At<'_, Drain>, (): ()) {
        if bell.gives_turn {
            turn().with(at, |turn, _| turn.0 = FIRST)
        }
    }
}
impl Pooled for Bell {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}

/// What a program does. It's all that its payload says.
#[derive(Clone, Copy, Debug)]
enum Does {
    Meet,
    /// Waits for its turn and hands it to the other one, so many times. They are 0 and 1.
    Pass(u32, u32),
    /// The same, but it never sleeps, and [aims](AIM) at the moment when the other goes to sleep.
    PassAwake(u32, u32),
    /// Gives the first thread its turn, and sleeps until it's its own again.
    SleepOnce,
    End(StartError),
    Panic,
    /// Loads a program that makes calls, and nothing else, until it is program 0's turn.
    Calls,
}
impl Does {
    fn words(self) -> [u32; 3] {
        match self {
            Does::Meet => [0, 0, 0],
            Does::Pass(who, times) => [1, who, times],
            Does::PassAwake(who, times) => [2, who, times],
            Does::SleepOnce => [3, 0, 0],
            Does::End(why) => [4, why as u32, 0],
            Does::Panic => [5, 0, 0],
            Does::Calls => [6, 0, 0],
        }
    }
    fn read(payload: &[u8]) -> Does {
        const NO_MEMORY: u32 = StartError::NoMemory as u32;
        const BAD_PROGRAM: u32 = StartError::BadProgram as u32;
        const KILLED: u32 = StartError::Killed as u32;
        match Cursor::new(payload).take::<[u32; 3]>() {
            Some([0, ..]) => Does::Meet,
            Some([1, who, times]) => Does::Pass(who, times),
            Some([2, who, times]) => Does::PassAwake(who, times),
            Some([3, ..]) => Does::SleepOnce,
            Some([4, NO_MEMORY, _]) => Does::End(StartError::NoMemory),
            Some([4, BAD_PROGRAM, _]) => Does::End(StartError::BadProgram),
            Some([4, KILLED, _]) => Does::End(StartError::Killed),
            Some([5, ..]) => Does::Panic,
            Some([6, ..]) => Does::Calls,
            what => panic!("no row launches {what:?}"),
        }
    }
}

/// Whose turn it is.
struct Turn(u32);
impl State for Turn {
    type Want = u32;
    type Got = ();
    const NAME: &'static str = "the token";
    fn ready(&self, who: &u32) -> bool {
        self.0 == *who
    }
    fn take(&mut self, _: &u32) {}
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

/// Between a thread that passes the token and one that does so awake: how much later the second hands it
/// back. If it's negative, the first goes to sleep so much later. Each time they move it towards the moment
/// when the first has just parked, because they know on which side of that they were. So they meet there on
/// any CPU, however fast.
static AIM: AtomicI32 = AtomicI32::new(0);
/// Whether the first had to sleep last time.
static SLEPT: AtomicBool = AtomicBool::new(false);
fn loiter(steps: i32) {
    (0..steps).for_each(|n| _ = black_box(n))
}

/// The CPU where a program last did [`Does::SleepOnce`].
static SLEPT_ON: AtomicU32 = AtomicU32::new(0);
/// The CPU where a program of [`Does::Calls`] was last heard of.
static RUNS_ON: AtomicU32 = AtomicU32::new(NOWHERE);
const NOWHERE: u32 = u32::MAX;

struct Rows {
    met: AtomicU32,
    threads: Pool<Role>,
    processes: Pool<Role>,
}
impl Rows {
    fn new() -> Rows {
        Rows {
            met: AtomicU32::new(0),
            threads: Pool::new::<Machine>(),
            processes: Pool::new::<Machine>(),
        }
    }
    fn meet(&self) {
        let n = self.met.fetch_add(1, AcqRel);
        let all = (n / 2 + 1) * 2;
        while self.met.load(Acquire) < all {
            spin_loop()
        }
        round_done()
    }
    fn pass(&self, cx: &mut Cx<'_, Machine>, who: u32) -> Result<(), StartError> {
        loiter(-AIM.load(Relaxed));
        let before = total(Count::Switch);
        let mine = turn().wait(&mut cx.at, &cx.me, who, Until::default());
        mine.or(Err(StartError::Killed))?;
        // Only we ever switch while the other one stays awake.
        let slept = total(Count::Switch) != before;
        SLEPT.store(slept, Relaxed);
        self.hand_on(cx, who);
        Ok(())
    }
    fn pass_awake(&self, cx: &mut Cx<'_, Machine>, who: u32) {
        while turn().try_now(&mut cx.at, &who).is_none() {
            spin_loop()
        }
        let aim = AIM.load(Relaxed);
        loiter(aim);
        let (closer, side) = if SLEPT.load(Relaxed) {
            (aim - 1, 4)
        } else {
            (aim + 1, 5)
        };
        AIM.store(closer, Relaxed);
        shared().out[side].fetch_add(1, Relaxed);
        self.hand_on(cx, who)
    }
    fn sleep_once(&self, cx: &mut Cx<'_, Machine>) -> Result<(), StartError> {
        SLEPT_ON.store(Cpu::cpu().id.0, Relaxed);
        turn().with(&mut cx.at, |turn, _| turn.0 = FIRST);
        let mine = turn().wait(&mut cx.at, &cx.me, 0, Until::default());
        mine.or(Err(StartError::Killed))
    }
    fn hand_on(&self, cx: &mut Cx<'_, Machine>, who: u32) {
        round_done();
        turn().with(&mut cx.at, |turn, _| turn.0 = 1 - who)
    }
}
impl Personality<Machine> for Rows {
    fn name(&self) -> PersonalityName {
        ROW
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
    /// A program that has done all it does here says that it never loaded.
    fn load(&self, cx: &mut Cx<'_, Machine>, what: &Launch<Machine>) -> Result<(), StartError> {
        match Does::read(&what.payload) {
            Does::Meet => self.meet(),
            Does::Pass(who, times) => (0..times).try_for_each(|_| self.pass(cx, who))?,
            Does::PassAwake(who, times) => (0..times).for_each(|_| self.pass_awake(cx, who)),
            Does::SleepOnce => self.sleep_once(cx)?,
            Does::End(why) => return Err(why),
            Does::Panic => panic!("a program's thread gives up"),
            Does::Calls => return load_code(cx, toy!("toy_calls")),
        }
        Err(StartError::BadProgram)
    }
}
/// Nobody asks it anything.
struct Role;
impl Pooled for Role {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ThreadRole<Machine> for Role {
    /// Only [`Does::Calls`] ever makes one.
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        RUNS_ON.store(Cpu::cpu().id.0, Relaxed);
        if turn().try_now(&mut cx.at, &0).is_some() {
            cx.end_process(WELL)
        }
    }
    fn trouble(&self, _: &mut Cx<'_, Machine>, _: Trouble) {
        unreachable!()
    }
    fn attention(&self, _: &mut Cx<'_, Machine>, _: Alerts) {
        unreachable!()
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
