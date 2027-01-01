//! The tests of `kernel/rows.rs`. The machine's first thread runs each, and launches the programs that it
//! needs. Those of the toy are machine code, from `programs/`. Those of this file's own personality do most
//! things in `load`, where a program has a thread, a process and an empty space.
//!
//! The rows are in the files beside this one. Here is what they share: the start, [`Row`] and the personality.
use carrick_arch::{Arch, CpuHead, CpuId, Frame, PAGE};
use carrick_bare::Shared;
#[cfg(target_arch = "aarch64")]
use carrick_cpu_arm64::note;
#[cfg(target_arch = "x86_64")]
use carrick_cpu_x86::note;
use carrick_kernel::{
    AllIdle, Ask, Cx, Exiting, Finding, Kernel, Kill, Kinds, LastOut, Launch, Named, Personality,
    Process, ProcessRole, Real, Roles, StallReport, Thread, ThreadRole, Trouble, panicked,
    run_with,
};
use carrick_ladder::{
    barrier::Barrier,
    kernels::ROWS,
    one_each::Cpu,
    toy::{TOY, Toy, load_code},
};
use carrick_mem::{Bytes, Pool, Pooled, Ref, Sys, TakeError, as_dyn};
use carrick_sync::{
    Alert, Alerts, At, Clock, Current, Drain, Ended, Gate, Keep, Law, Level, Locked, Node, ObjectL,
    Owed, Platform, SpinLock, State, Ticks, Timed, TimerL, Timers, Top, Until,
};
use carrick_wire::{
    BootRecord, Count, Cursor, ElfNote, End, Event, How, PersonalityName, StartError, TraceRing,
    bytes_of,
};
use core::{
    cell::Cell,
    fmt::Write as _,
    hint::{black_box, spin_loop},
    panic::PanicInfo,
    ptr::{self, NonNull, null_mut},
    sync::atomic::{
        AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize,
        Ordering::{AcqRel, Acquire, Relaxed, Release},
    },
};

type Machine = Real<Cpu>;

/// The machine code of one of the ladder's programs.
#[cfg(target_arch = "x86_64")]
macro_rules! toy {
    ($name:literal) => {
        include_bytes!(concat!("../../programs/", $name, ".x86_64.bin")) as &[u8]
    };
}
#[cfg(target_arch = "aarch64")]
macro_rules! toy {
    ($name:literal) => {
        include_bytes!(concat!("../../programs/", $name, ".aarch64.bin")) as &[u8]
    };
}

mod exec;
mod family;
mod idle_check;
mod members;
mod operations;
mod programs;
mod threads;
mod times;

static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(null_mut());
fn record() -> &'static BootRecord {
    // SAFETY: `kernel_main` stored it first of all, and nobody writes to it.
    unsafe { &*RECORD.load(Relaxed) }
}
#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(ptr::from_ref(record).cast_mut(), Relaxed);
    if test() == "a_panic_before_the_kernel_exists_is_recorded" && cpu == CpuId(0) {
        panic!("nothing is here yet")
    }
    run_with::<Cpu>(record, cpu, add, first, quiet)
}
fn add(kinds: &mut Kinds<Machine>, at: &mut At<'_, Top>) -> Result<(), TakeError> {
    let turn = Machine::memory().keep(at, Gate::new(Turn(0, None, None)))?;
    TURN.store(ptr::from_ref(turn).cast_mut(), Relaxed);
    let bells = Pool::listed::<Machine, _>(at)?;
    let bells = Machine::memory().keep(at, bells)?;
    BELLS.store(ptr::from_ref(bells).cast_mut(), Relaxed);
    kinds.add(at, Rows::new())?;
    kinds.add(at, family::Kin::new())?;
    let exec = exec::Exec::new(kinds, at)?;
    kinds.add(at, exec)?;
    kinds.add(at, Toy::new(passed))
}
/// Programs take turns through this, and the first thread too.
static TURN: AtomicPtr<Gate<Turn, ObjectL, Machine>> = AtomicPtr::new(null_mut());
fn turn() -> &'static Gate<Turn, ObjectL, Machine> {
    // SAFETY: `add` stored it before there was a thread, and it stays.
    unsafe { &*TURN.load(Relaxed) }
}
/// Every bell that the rows' personality knows.
static BELLS: AtomicPtr<Pool<Bell>> = AtomicPtr::new(null_mut());
fn bells() -> &'static Pool<Bell> {
    // SAFETY: as above.
    unsafe { &*BELLS.load(Relaxed) }
}
/// The stack of the row's own thread.
const OURS: u64 = 1;
/// The first thread's own number there. Programs are 0 and 1.
const FIRST: u32 = 2;
const NOBODYS: u32 = 3;
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    panicked::<Cpu>(record(), info)
}
#[used]
#[unsafe(link_section = ".note.carrick")]
static NOTE: ElfNote = note([ROW, family::KIN, TOY, exec::EXEC]);
const ROW: PersonalityName = PersonalityName::of(b"row");
const NOBODY: PersonalityName = PersonalityName::of(b"");

fn shared() -> &'static Shared {
    let page = Frame(Shared::at(record()).0 / PAGE as u64);
    // SAFETY: the runner put it there before any CPU ran, and all its uses are atomic.
    unsafe { Cpu::window(page).cast().as_ref() }
}
/// The row that the runner has asked for.
fn test() -> &'static str {
    ROWS[shared().test.load(Relaxed) as usize].name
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
/// Somebody has handed on the toy's token. That is a round only where nothing else is one.
fn passed() {
    if PASSES_COUNT.load(Relaxed) {
        round_done()
    }
}
static PASSES_COUNT: AtomicBool = AtomicBool::new(false);

/// The row has done all that it wanted.
static OVER: AtomicBool = AtomicBool::new(false);
fn first(at: &mut At<'_, Top>, me: &Current<'_, Machine>, kernel: &'static Kernel<Machine>) {
    let mut row = Row { at, me, kernel };
    let test = test();
    let counts = matches!(
        test,
        "two_programs_pass_a_token"
            | "a_fault_ends_only_its_program"
            | "a_program_keeps_its_registers"
    );
    PASSES_COUNT.store(counts, Relaxed);
    // The runner wants to see every CPU, and which one gets the next thread is anybody's guess.
    row.each_cpu_runs_one();
    row.each_cpu_wrote_that_down();
    let rows = [
        threads::row,
        programs::row,
        idle_check::row,
        family::row,
        times::row,
        exec::row,
        members::row,
        operations::row,
    ];
    let known = rows.iter().any(|one| one(&mut row, test));
    assert!(known, "{test} isn't in this kernel file");
    OVER.store(true, Release);
}
/// No thread will ever run again, so every count is exact. Every row ends here, and wants all of it back.
fn quiet(_: &mut AllIdle<'_, Machine>) {
    assert!(
        OVER.load(Acquire),
        "every thread sleeps, and the row isn't over"
    );
    for (what, made, gone) in [
        ("frames", Count::FrameOut, Count::FrameBack),
        ("pieces of the heap", Count::PieceOut, Count::PieceBack),
        ("kernel stacks", Count::StackOut, Count::StackBack),
    ] {
        let left = left(made, gone);
        assert!(left == 0, "{left} {what} never came back");
    }
    let (taken, nobodys) = (TAKEN_BACK.load(Relaxed), NOBODYS_TIME.load(Relaxed));
    if nobodys != 0 {
        // Not `nobodys` itself: on some hosts an alarm rings a moment too early, and the machine would have waited all the same.
        let (stayed, whole) = (Cpu::now().0 - taken, nobodys - taken);
        assert!(
            stayed < whole / 2,
            "the machine was over, and stayed until a time that nobody waits for"
        );
        shared().out[1].store(stayed * 1_000_000 / record().counter_hz, Relaxed);
    }
    shared().out[2].store(total(Count::Switch), Relaxed);
    shared().out[3].store(total(Count::Wake), Relaxed);
}
/// How many are out. While other CPUs are busy, that may have changed already.
fn left(made: Count, gone: Count) -> u64 {
    // This first, or one that is made and gone meanwhile would count as minus one.
    let gone = total(gone);
    total(made) - gone
}
/// Over all CPUs.
fn total(what: Count) -> u64 {
    let one = |cpu| trace_of(cpu).counts[what as usize].load(Relaxed);
    (0..record().cpus).map(one).sum()
}
fn trace_of(cpu: u32) -> &'static TraceRing {
    assert!(cpu < record().cpus);
    let rings = Cpu::window(Frame(record().trace / PAGE as u64)).cast::<TraceRing>();
    // SAFETY: the loader made one for each CPU, on whole pages, and all their uses are atomic.
    unsafe { rings.add(cpu as usize).as_ref() }
}

/// What this CPU has noted last. [`Event::EnterUser`] comes after its last look at what others have told it. So from
/// there on only an interrupt gets it out of its program.
fn last_event(cpu: u32) -> u32 {
    let ring = trace_of(cpu);
    let last = (ring.next.load(Acquire) - 1) as usize;
    ring.entries[last % ring.entries.len()].event.load(Relaxed)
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
            payload: Bytes::new(self.at, payload)?.share(self.at)?,
            stdio: [None, None, None],
            image: None,
            most_threads: None,
        };
        self.kernel.launch(self.at, personality, what)
    }
    /// Launches toy programs, and says how each has ended.
    fn toys<const N: usize>(&mut self, all: [&[u8]; N]) -> [End; N] {
        let all = all.map(|code| self.toy(code));
        // One that isn't there never passes the token on, and the others would wait for ever.
        all.iter().for_each(|process| self.has_loaded(process));
        all.map(|process| self.end_of(&process))
    }
    fn toy(&mut self, code: &[u8]) -> Ref<Process<Machine>> {
        self.try_to_launch(TOY, code).expect("a toy program")
    }
    fn has_loaded(&mut self, process: &Process<Machine>) {
        let loaded = process.loaded(self.at, self.me, Until::default());
        let loaded = loaded.expect("nobody kills the first thread");
        loaded.expect("a program");
    }
    fn end_of(&mut self, process: &Process<Machine>) -> End {
        let end = process.closed(self.at, self.me, Until::default());
        end.expect("nobody kills the first thread")
    }
    /// Somebody keeps a CPU from now on, until [`Self::let_go`] or until a program runs.
    fn keep_a_cpu(&mut self) -> Ref<Process<Machine>> {
        BEGAN_ON.store(NOWHERE, Relaxed);
        RUNS_ON.store(NOWHERE, Relaxed);
        IS_KEPT.store(false, Relaxed);
        KEEPS.store(true, Relaxed);
        let keeper = self.launch(Does::KeepsACpu);
        spin_until(|| IS_KEPT.load(Acquire));
        keeper
    }
    /// We go on where we are.
    fn let_go(&mut self) {
        KEEPS.store(false, Release)
    }
    /// For a program that computes. It would keep its CPU, so the idle check never sees that it's forgotten.
    fn end_in_time(&mut self, process: &Process<Machine>) -> End {
        let until = Until {
            deadline: Some(too_late()),
            accept: Alerts::NONE,
        };
        let end = process.closed(self.at, self.me, until);
        end.expect("a program computes that should have ended")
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
        match record().cpus {
            1 => self.together([Does::Meet]),
            2 => self.together([(); 2].map(|()| Does::Meet)),
            4 => self.together([(); 4].map(|()| Does::Meet)),
            8 => self.together([(); 8].map(|()| Does::Meet)),
            n => panic!("no row is for {n} CPUs"),
        }
    }
    /// Each CPU has the program that it ran in its own trace. Nobody has written much there yet.
    fn each_cpu_wrote_that_down(&self) {
        for (cpu, ran) in (0..record().cpus).zip(&MET_ON) {
            let (ring, ran) = (trace_of(cpu), ran.load(Relaxed));
            let written = ring.next.load(Acquire) as usize;
            assert!(written <= ring.entries.len(), "it began again");
            let noted = ring.entries[..written].iter().any(|entry| {
                let [event, thread] = [&entry.event, &entry.thread].map(|n| n.load(Relaxed));
                let to = entry.a.load(Relaxed);
                (event, u64::from(thread), to) == (Event::Switch as u32, ran, ran)
            });
            assert!(
                noted,
                "CPU {cpu} ran thread {ran}, and its trace has nothing of that"
            );
        }
    }
    /// Until no more than these are out, without sleeping. A process can be closed a moment before its thread
    /// has left its stack.
    fn wait_for_stacks(&self, out: u64) {
        while left(Count::StackOut, Count::StackBack) > out {
            spin_loop()
        }
    }
    fn wait_for_turn(&mut self, who: u32) {
        let mine = turn().wait(self.at, self.me, who, Until::default());
        mine.expect("nobody kills the first thread")
    }
    fn sleep_until(&mut self, deadline: Ticks) {
        sleep_until(self.at, self.me, deadline)
    }
    fn bell(&mut self, gives_turn: bool) -> Ref<Bell> {
        new_bell(self.at, bells(), gives_turn)
    }
    fn give_turn_to(&mut self, who: u32) {
        turn().with(self.at, |turn, _| turn.0 = who)
    }
}
/// Its role takes note.
const RING: Alert = Alert::new(1);
/// Its role takes note, and waits for something that never comes.
const SLEEP: Alert = Alert::new(2);
/// How long a program of [`Does::Calls`] waits, once it has its turn, before it ends itself.
static EXITS_LATER: AtomicI32 = AtomicI32::new(0);
/// Which program of [`Does::Calls`] stays in its call until this says [`NOBODY_STAYS`]. Its thread hasn't left yet by then, so whoever ends the
/// process meanwhile could still change how.
static WHO_STAYS: AtomicU32 = AtomicU32::new(NOBODY_STAYS);
const NOBODY_STAYS: u32 = 0;
const WHO_EXITS: u32 = 1;
const WHO_DOESNT: u32 = 2;
/// It has its turn, and exits only after its stay.
const WHO_IS_ABOUT_TO: u32 = 3;
/// One stays.
static HAS_STAYED: AtomicBool = AtomicBool::new(false);
/// The program of [`Does::Listen`] may still make calls.
static GOES_ON: AtomicBool = AtomicBool::new(true);
const WELL: End = End {
    how: How::Exited,
    code: 0,
};
const FAULTED: End = End {
    how: How::Faulted,
    code: 0,
};
const KILLED: End = End {
    how: How::Killed,
    code: 0,
};
const OUT_OF_MEMORY: End = End {
    how: How::OutOfMemory,
    code: 0,
};
/// How a program of [`Does::Calls`] ends itself.
const SEVEN: End = End {
    how: How::Exited,
    code: 7,
};
fn late(deadline: Ticks) -> u64 {
    let now = Cpu::now();
    assert!(now >= deadline, "too early");
    now.0 - deadline.0
}
/// Whether a program of [`Does::SetsATime`] or [`Does::SetsItsEnd`] has made its first call, and whether its bell
/// has rung.
static HAS_SET: AtomicBool = AtomicBool::new(false);
static RANG: AtomicBool = AtomicBool::new(false);
/// For [`Does::SharesAClock`].
static CLOCK: AtomicPtr<Timers<Machine>> = AtomicPtr::new(null_mut());
/// For [`Does::LeavesATime`]: the bell, the time that it waits for, and when the first thread has taken it back. 0 is not yet.
static NOBODYS_TIME: AtomicU64 = AtomicU64::new(0);
static TAKEN_BACK: AtomicU64 = AtomicU64::new(0);
static LEFT_BELL: AtomicPtr<Bell> = AtomicPtr::new(null_mut());
/// Each bell that rings keeps its CPU until the first thread says that it isn't held any more.
static HOLDS: AtomicBool = AtomicBool::new(false);
static IS_HELD: AtomicBool = AtomicBool::new(false);
/// For [`Does::PassBesideAnAlarm`]: how long after it is set each alarm rings, on the CPUs' clock.
static RINGS_AFTER: AtomicU64 = AtomicU64::new(0);
/// An object that waits for a time. Then it may give the first thread its turn.
struct Bell {
    node: Node<Clock, TimerL, Machine>,
    /// Where it waits, or did.
    clock: AtomicPtr<Timers<Machine>>,
    gives_turn: bool,
}
impl Bell {
    fn new(gives_turn: bool) -> Bell {
        Bell {
            node: Node::new(),
            clock: AtomicPtr::new(null_mut()),
            gives_turn,
        }
    }
}
fn new_bell(at: &mut At<'_, Top>, pool: &'static Pool<Bell>, gives_turn: bool) -> Ref<Bell> {
    Ref::new(at, pool, Bell::new(gives_turn)).expect("room for a bell")
}
fn ring_at(at: &mut At<'_, Top>, bell: &Ref<Bell>, clock: &'static Timers<Machine>, when: Ticks) {
    bell.clock.store(ptr::from_ref(clock).cast_mut(), Relaxed);
    clock.enrol_timer(at, bell, |bell: &Bell| &bell.node, when)
}
impl Timed for Bell {
    type P = Machine;
    type Ref = Ref<Bell>;
    fn owed(&self) -> Option<&Owed<Machine>> {
        None
    }
    fn time_is_over(bell: &Ref<Bell>, at: &mut At<'_, Drain>, _: Ticks) {
        RANG.store(true, Relaxed);
        if HOLDS.load(Relaxed) {
            IS_HELD.store(true, Release);
            spin_until(|| !IS_HELD.load(Acquire))
        }
        if GOES_DEEP.load(Relaxed) {
            go_down(11);
            WENT_DEEP.store(trace_of(Cpu::cpu().id.0).next.load(Relaxed), Release)
        }
        if let Some(process) = turn().with(at, |turn, _| turn.2.take()) {
            process.end(at, Kill::Asked)
        }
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
    /// The same, and then it loads a program that never calls and never ends.
    SleepAndCompute,
    End(StartError),
    Panic,
    /// It ends, and each of its roles drops a [`Mark`] as it does.
    EndInOrder,
    /// Loads a program that makes calls, and nothing else, until it is program 0's turn.
    Calls,
    /// Leaves its thread beside the [`Turn`], for alerts. Then it loads a program that never ends, and either
    /// makes calls or doesn't.
    Listen(bool),
    /// Loads a program that computes for a long time between two calls. The first has an object wait for a
    /// time: half a millisecond from now (2), now (1), or one so long ago that only an errand is left (0).
    SetsATime(u32),
    /// The same, but the object ends the program.
    SetsItsEnd(u32),
    /// 0 leaves its CPU's clock for the other one, and an object waits there already. 1 is on another CPU, and has
    /// an object wait there for a later time.
    SharesAClock(u32),
    /// Takes [`BUSY`] again and again, until it's gone.
    KeepsALockBusy,
    /// Sees to it that something is there for the first thread, once that sleeps. And doesn't say so.
    TellsNobody,
    /// Sleeps until [`WAKES`] that many times, as the first thread does.
    SleepsAsLong(u32),
    /// Keeps its CPU until the other one has rung a bell, and sleeps again.
    OutlastsTheBell,
    /// Keeps its CPU until [`KEEPS`] says no, or a program is heard of in [`RUNS_ON`]. So everybody else has to share
    /// the others.
    KeepsACpu,
    /// Measures how long a copy takes.
    TimesCopies,
    /// Has an object wait on its CPU's clock for a time that is far away, and ends.
    LeavesATime,
    /// Sleeps until this CPU has no alarm set any more.
    OutlastsItsAlarm,
    /// As program 0 of [`Does::Pass`], for as long as a bell [`HOLDS`]. While it waits for its turn, an alarm rings on its CPU, and
    /// that waits until the first thread [lets it go on](IS_HELD).
    PassBesideAnAlarm,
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
            Does::EndInOrder => [7, 0, 0],
            Does::Listen(calls) => [8, calls.into(), 0],
            Does::SetsATime(when) => [9, when, 0],
            Does::SharesAClock(who) => [10, who, 0],
            Does::SleepAndCompute => [11, 0, 0],
            Does::SetsItsEnd(when) => [12, when, 0],
            Does::KeepsALockBusy => [15, 0, 0],
            Does::TellsNobody => [13, 0, 0],
            Does::SleepsAsLong(times) => [14, times, 0],
            Does::OutlastsTheBell => [16, 0, 0],
            Does::KeepsACpu => [18, 0, 0],
            Does::TimesCopies => [17, 0, 0],
            Does::LeavesATime => [19, 0, 0],
            Does::OutlastsItsAlarm => [20, 0, 0],
            Does::PassBesideAnAlarm => [21, 0, 0],
        }
    }
    fn read(payload: &[u8]) -> Does {
        const NO_MEMORY: u32 = StartError::NoMemory as u32;
        const BAD_PROGRAM: u32 = StartError::BadProgram as u32;
        const SHARED_PAGE: u32 = StartError::SharedPage as u32;
        const KILLED: u32 = StartError::Killed as u32;
        match Cursor::new(payload).take::<[u32; 3]>() {
            Some([0, ..]) => Does::Meet,
            Some([1, who, times]) => Does::Pass(who, times),
            Some([2, who, times]) => Does::PassAwake(who, times),
            Some([3, ..]) => Does::SleepOnce,
            Some([4, NO_MEMORY, _]) => Does::End(StartError::NoMemory),
            Some([4, BAD_PROGRAM, _]) => Does::End(StartError::BadProgram),
            Some([4, SHARED_PAGE, _]) => Does::End(StartError::SharedPage),
            Some([4, KILLED, _]) => Does::End(StartError::Killed),
            Some([5, ..]) => Does::Panic,
            Some([6, ..]) => Does::Calls,
            Some([7, ..]) => Does::EndInOrder,
            Some([8, calls, _]) => Does::Listen(calls == 1),
            Some([9, when, _]) => Does::SetsATime(when),
            Some([10, who, _]) => Does::SharesAClock(who),
            Some([11, ..]) => Does::SleepAndCompute,
            Some([12, when, _]) => Does::SetsItsEnd(when),
            Some([15, ..]) => Does::KeepsALockBusy,
            Some([13, ..]) => Does::TellsNobody,
            Some([14, times, _]) => Does::SleepsAsLong(times),
            Some([16, ..]) => Does::OutlastsTheBell,
            Some([18, ..]) => Does::KeepsACpu,
            Some([17, ..]) => Does::TimesCopies,
            Some([19, ..]) => Does::LeavesATime,
            Some([20, ..]) => Does::OutlastsItsAlarm,
            Some([21, ..]) => Does::PassBesideAnAlarm,
            what => panic!("no row launches {what:?}"),
        }
    }
}

/// Whose turn it is, the thread that listens, and the process that the next bell ends.
struct Turn(
    u32,
    Option<Ref<Thread<Machine>>>,
    Option<Ref<Process<Machine>>>,
);
impl State for Turn {
    type Shared = ();
    type Want = u32;
    type Got = ();
    const NAME: &'static str = "the token";
    fn ready(&self, _: &(), who: &u32) -> bool {
        self.0 == *who
    }
    fn take(&mut self, _: &(), _: &u32) {}
}
/// How often somebody has asked whether it's there.
struct Lost(AtomicU32);
/// Outside of the gate, so that somebody can change it without the law.
static IT_CAME: AtomicBool = AtomicBool::new(false);
impl State for Lost {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "what nobody tells it of";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0.fetch_add(1, Relaxed);
        IT_CAME.load(Relaxed)
    }
    fn take(&mut self, _: &(), _: &()) {}
}
static LOST: AtomicPtr<Gate<Lost, ObjectL, Machine>> = AtomicPtr::new(null_mut());

/// What the rows' personality tells the idle check: every bell twice, and that a process has broken a law.
static SHOWN_TWICE: AtomicBool = AtomicBool::new(false);
static BREAKS_ITS_LAW: AtomicBool = AtomicBool::new(false);
/// A bell uses more than 12 KiB of the stack that it rings on.
static GOES_DEEP: AtomicBool = AtomicBool::new(false);
/// How much its CPU had traced by then. That CPU has nothing to do, so the next event says that it sleeps.
static WENT_DEEP: AtomicU64 = AtomicU64::new(u64::MAX);
#[inline(never)]
fn go_down(more: u32) {
    let kilobyte = black_box([0_u64; 128]);
    if more > 0 {
        go_down(more - 1)
    }
    black_box(&kilobyte);
}

/// When both CPUs wake. And whether one of them looks at everything just then, and how often it did.
static WAKES: AtomicU64 = AtomicU64::new(0);
/// How long before that they set out to sleep, and how long after it the check still goes on.
static AHEAD: AtomicU64 = AtomicU64::new(0);
static LOOKING: AtomicBool = AtomicBool::new(false);
static MET: AtomicU32 = AtomicU32::new(0);
/// Whether the next check is to send a late nudge, and how many have been sent.
static NUDGE_IS_LATE: AtomicBool = AtomicBool::new(false);
static NUDGES: AtomicU32 = AtomicU32::new(0);
/// In ten seconds. Nothing here takes that long unless somebody is forgotten. The runner notices that too, but
/// only after a minute, and it can't say who.
fn too_late() -> Ticks {
    Ticks(Cpu::now().0 + 10 * record().counter_hz)
}
/// When a program that makes calls, and nothing else, should long have ended.
static CALLS_UNTIL: AtomicU64 = AtomicU64::new(0);
/// 0.2 ms, on the CPUs' clock.
fn soon() -> u64 {
    record().counter_hz / 5_000
}
const STAYS: &str = "a CPU has left, and another one looks at everything";

fn sleep_until(at: &mut At<'_, Top>, me: &Current<'_, Machine>, deadline: Ticks) {
    let never = Gate::<Never, ObjectL, Machine>::new(Never);
    let until = Until {
        deadline: Some(deadline),
        accept: Alerts::NONE,
    };
    let end = never.wait(at, me, (), until);
    assert!(matches!(end, Err(Ended::TimedOut)), "{end:?}")
}
/// An idle CPU leaves an alarm set that nobody waits for (#5236). This returns once none is set on this CPU, and until somebody asks for
/// another one, only another CPU wakes it. Nobody may wake it meanwhile.
///
/// We sleep until a time that is later than the end of any old slice. So whatever is set rings no later than that, and only a ring can
/// end the sleep. If the host has kept us from sleeping until that time was over, nothing had to ring. Then it begins again.
fn outlast_the_alarm(cx: &mut Cx<'_, Machine>) {
    let ring = trace_of(Cpu::cpu().id.0);
    let mut has_slept = false;
    while !has_slept {
        let before = ring.next.load(Relaxed);
        let later = Ticks(Cpu::now().0 + record().counter_hz / 100);
        sleep_until(&mut cx.at, &cx.me, later);
        has_slept = (before..ring.next.load(Relaxed)).any(|nth| {
            let entry = &ring.entries[nth as usize % ring.entries.len()];
            entry.event.load(Relaxed) == Event::Idle as u32
        })
    }
}
struct Never;
impl State for Never {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "something that never comes";
    fn ready(&self, _: &(), _: &()) -> bool {
        false
    }
    fn take(&mut self, _: &(), _: &()) {}
}

/// Between a thread that passes the token and one that does so awake: how much later the second hands it
/// back. If it's negative, the first goes to sleep so much later. Each time they move it towards the moment
/// when the first has just parked, because they know on which side of that they were. So they meet there on
/// any CPU, however fast.
static AIM: AtomicI32 = AtomicI32::new(0);
/// Somebody does [`Does::Pass`], and the next time that its CPU sleeps, it waits for its turn.
static HAS_ASKED: AtomicBool = AtomicBool::new(false);
/// Whether the first had to sleep last time.
static SLEPT: AtomicBool = AtomicBool::new(false);
fn loiter(steps: i32) {
    (0..steps).for_each(|n| _ = black_box(n))
}

/// The thread that last did [`Does::Meet`] on each CPU.
static MET_ON: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
/// The CPU where a program last did [`Does::SleepOnce`].
static SLEPT_ON: AtomicU32 = AtomicU32::new(0);
/// The CPU where a program of [`Does::Calls`] was last heard of, or where one has loaded that computes.
static RUNS_ON: AtomicU32 = AtomicU32::new(NOWHERE);
/// Where a program made its first call since [`Row::keep_a_cpu`]. By now it may be somewhere else.
static BEGAN_ON: AtomicU32 = AtomicU32::new(NOWHERE);
const NOWHERE: u32 = u32::MAX;
/// For [`Does::KeepsACpu`]: whether it's to go on with that, and whether it has begun.
static KEEPS: AtomicBool = AtomicBool::new(false);
static IS_KEPT: AtomicBool = AtomicBool::new(false);
/// For [`Does::KeepsALockBusy`], and how many do that.
static BUSY: AtomicPtr<SpinLock<Machine>> = AtomicPtr::new(null_mut());
static BUSY_CPUS: AtomicU32 = AtomicU32::new(0);
/// How long whoever takes it keeps it, on the CPUs' clock.
static BUSY_FOR: AtomicU64 = AtomicU64::new(0);
/// How often anybody has had it.
static TAKEN: AtomicU64 = AtomicU64::new(0);
/// How often others have had it again in one wait, at most: if nobody keeps it, and if everybody does.
static MOST_TURNS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// Takes it once, and counts how often others have it meanwhile.
///
/// The host may stop us at any time, and then nobody can promise us anything. So the count begins again whenever two
/// of our looks are more than 2 us apart.
fn takes_a_busy_lock(lock: &SpinLock<Machine>) {
    let keeps = BUSY_FOR.load(Relaxed);
    let stopped = record().counter_hz / 500_000;
    let (seen, looked) = (Cell::new(TAKEN.load(Relaxed)), Cell::new(Cpu::now().0));
    let (again, most) = (Cell::new(0_u64), Cell::new(0_u64));
    let look = |_| {
        let (taken, now) = (TAKEN.load(Relaxed), Cpu::now().0);
        let others_had_it = seen.replace(taken) != taken;
        if now - looked.replace(now) > stopped {
            again.set(0)
        } else if others_had_it {
            again.set(again.get() + 1);
            most.set(most.get().max(again.get()))
        }
        spin_loop()
    };
    let hold = || {
        TAKEN.store(TAKEN.load(Relaxed) + 1, Relaxed);
        if keeps != 0 {
            let opens = Cpu::now().0 + keeps;
            // Without a pause, because no real hold has one.
            while Cpu::now().0 < opens {}
        }
    };
    // SAFETY: we hold no other lock, and don't sleep with this one.
    unsafe { lock.hold_with(look, hold) }
    let most_of_all = &MOST_TURNS[usize::from(keeps != 0)];
    // Seldom, because each write would keep the others from the lock for a moment.
    if most.get() > most_of_all.load(Relaxed) {
        most_of_all.fetch_max(most.get(), Relaxed);
    }
}

/// The steps of a program's end so far, a digit for each: its thread's role ends (1), then what that has dropped
/// (2), its process's role (3), and what that has dropped (4). A 9 means that the space is still there.
static ENDED: AtomicU32 = AtomicU32::new(0);
fn note_step(step: u32) {
    ENDED.store(ENDED.load(Relaxed) * 10 + step, Release)
}
/// Far longer than it takes to wake a CPU.
const LONG: i32 = 50_000;
/// It says when it ends.
struct Mark(u32);
impl Pooled for Mark {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        if self.0 == 4 {
            loiter(LONG)
        }
        note_step(self.0)
    }
}

/// This CPU will answer nobody for a while. So whatever free memory it has goes to all.
fn keeps_no_memory(cx: &mut Cx<'_, Machine>) {
    let _ = Machine::memory().frames.empty_pocket(&mut cx.at.lend());
}
/// Keeps this CPU until another one has done something.
fn spin_until(done: impl FnMut() -> bool) {
    spin_until_or(ONE_WAITS, done)
}
/// The same. If that never happens, it stops with `why`.
fn spin_until_or(why: &str, mut done: impl FnMut() -> bool) {
    let too_late = too_late();
    while !done() {
        assert!(Cpu::now() < too_late, "{why}");
        spin_loop()
    }
}
const ONE_WAITS: &str = "one waits, and no CPU takes the other";
static HERE: Barrier = Barrier::new();
/// Whether a thread for each other CPU comes too before `leaves`. Until then each keeps its CPU.
fn come_until(leaves: Ticks) -> bool {
    let stays = || {
        spin_loop();
        Cpu::now() < leaves
    };
    HERE.come(record().cpus, stays)
}
/// As many threads as there are CPUs wait here for each other, each on one.
fn meet() {
    assert!(come_until(too_late()), "{ONE_WAITS}");
    round_done()
}
/// The same where they also sleep until some time. The other one may be waiting for the clock of this CPU.
fn meet_or_sleep(at: &mut At<'_, Top>, me: &Current<'_, Machine>) {
    let too_late = too_late();
    while !come_until(Ticks(Cpu::now().0 + soon())) {
        assert!(Cpu::now() < too_late, "{ONE_WAITS}");
        sleep_until(at, me, Ticks(Cpu::now().0 + soon()))
    }
    round_done()
}

struct Rows {
    threads: Pool<Role>,
    processes: Pool<Role>,
    marks: Pool<Mark>,
}
impl Rows {
    fn new() -> Rows {
        Rows {
            threads: Pool::new::<Machine>(),
            processes: Pool::new::<Machine>(),
            marks: Pool::new::<Machine>(),
        }
    }
    fn role(&'static self, at: &mut At<'_, Top>, does: Does, step: u32) -> Result<Role, TakeError> {
        let marked = matches!(does, Does::EndInOrder);
        let mark = marked.then(|| Ref::new(at, &self.marks, Mark(step)));
        let rings = if let Does::SetsATime(when) | Does::SetsItsEnd(when) = does {
            Some(Rings {
                bell: Ref::new(at, bells(), Bell::new(false))?,
                when,
                ends: matches!(does, Does::SetsItsEnd(_)),
            })
        } else {
            None
        };
        let keeps = Locked::new(Keeps(mark.transpose()?));
        Ok(Role { keeps, rings })
    }
}
impl Named for Rows {
    const NAME: PersonalityName = ROW;
}
impl Personality<Machine> for Rows {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Machine>,
    ) -> Result<Roles<Machine>, StartError> {
        let does = Does::read(&what.payload);
        let (process, thread) = (self.role(at, does, 4)?, self.role(at, does, 2)?);
        let process = Ref::new(at, &self.processes, process)?;
        let thread = Ref::new(at, &self.threads, thread)?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<Machine>),
            thread: as_dyn!(thread, dyn ThreadRole<Machine>),
        })
    }
    fn audit(&self, idle: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        let wakes = WAKES.load(Relaxed);
        if Cpu::now().0 < wakes {
            LOOKING.store(true, Release);
            // Long enough for the other CPU to wake.
            while Cpu::now().0 < wakes + AHEAD.load(Relaxed) {
                spin_loop()
            }
            MET.fetch_add(1, Relaxed);
            LOOKING.store(false, Release)
        }
        if NUDGE_IS_LATE.swap(false, Relaxed) {
            let others = (0..record().cpus).map(CpuId);
            others
                .filter(|cpu| *cpu != Cpu::cpu().id)
                .for_each(Cpu::wake);
            let long_enough = Cpu::now().0 + soon();
            while Cpu::now().0 < long_enough {
                spin_loop()
            }
            NUDGES.fetch_add(1, Relaxed);
        }
        idle.each(bells(), |bell, idle| {
            // SAFETY: no clock ever goes away.
            let Some(clock) = (unsafe { bell.clock.load(Relaxed).as_ref() }) else {
                return Ok(());
            };
            if SHOWN_TWICE.load(Relaxed) {
                idle.look(clock, &bell.node)?
            }
            idle.look(clock, &bell.node)
        })
    }
}
/// Nobody asks it anything.
struct Role {
    keeps: Locked<Keeps, ObjectL, Machine>,
    rings: Option<Rings>,
}
/// For [`Does::SetsATime`] and [`Does::SetsItsEnd`].
struct Rings {
    bell: Ref<Bell>,
    when: u32,
    ends: bool,
}
struct Keeps(Option<Ref<Mark>>);
impl Law for Keeps {
    /// Nothing waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Role {
    fn pass(&self, cx: &mut Cx<'_, Machine>, who: u32) -> Result<(), StartError> {
        loiter(-AIM.load(Relaxed));
        let before = total(Count::Switch);
        HAS_ASKED.store(true, Release);
        let mine = turn().wait(&mut cx.at, &cx.me, who, Until::default());
        mine.or(Err(StartError::Killed))?;
        // Only we ever switch while the other one stays awake.
        let slept = total(Count::Switch) != before;
        SLEPT.store(slept, Relaxed);
        self.hand_on(cx, who);
        Ok(())
    }
    fn pass_awake(&self, cx: &mut Cx<'_, Machine>, who: u32) {
        spin_until(|| turn().try_now(&mut cx.at, &who).is_some());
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
    fn mark(&self, at: &mut At<'_, Drain>) -> Option<Ref<Mark>> {
        self.keeps.with(at, |keeps, _| keeps.0.take())
    }
}
impl Role {
    fn set_a_time(&self, cx: &mut Cx<'_, Machine>, rings: &Rings) {
        let Rings { bell, when, ends } = rings;
        if HAS_SET.swap(true, Relaxed) {
            assert!(!ends, "a killed program goes on");
            // It has computed for far longer than that.
            assert!(
                RANG.load(Relaxed),
                "a call's time has long passed, and nobody has heard it: {when}"
            );
            return cx.end_process(WELL);
        }
        if *ends {
            let its = cx.process().clone();
            turn().with(&mut cx.at, |turn, _| turn.2 = Some(its))
        }
        let due = match when {
            0 => 0,
            1 => Cpu::now().0,
            _ => Cpu::now().0 + record().counter_hz / 2_000,
        };
        ring_at(&mut cx.at, bell, Machine::clock(), Ticks(due));
        // The alarm isn't set yet. That can wait, so this CPU may still try for a lock. Other things can't.
        let earlier = Cpu::cpu().pending.load(Relaxed) & CpuHead::EARLIER != 0;
        if earlier && Machine::try_again(0) {
            shared().out[1].fetch_add(1, Relaxed);
        }
    }
}
impl Pooled for Role {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ThreadRole<Machine> for Role {
    /// A program that has done all it does here says that it never loaded.
    fn load(&self, cx: &mut Cx<'_, Machine>, payload: &Bytes<Machine>) -> Result<(), StartError> {
        match Does::read(payload) {
            Does::Meet => {
                MET_ON[Cpu::cpu().id.0 as usize].store(cx.thread().id().0, Relaxed);
                meet()
            }
            Does::OutlastsTheBell => {
                let here = Cpu::cpu().id;
                RUNS_ON.store(here.0, Release);
                let other = trace_of(1 - here.0);
                spin_until(|| other.next.load(Acquire) > WENT_DEEP.load(Acquire))
            }
            Does::KeepsALockBusy => {
                BUSY_CPUS.fetch_add(1, Relaxed);
                // SAFETY: the first thread has made it, and it stays.
                while let Some(lock) = unsafe { BUSY.load(Acquire).as_ref() } {
                    takes_a_busy_lock(lock)
                }
            }
            Does::TimesCopies => times::times_copies(cx),
            Does::Pass(who, times) => (0..times).try_for_each(|_| self.pass(cx, who))?,
            Does::PassAwake(who, times) => (0..times).for_each(|_| self.pass_awake(cx, who)),
            Does::SleepOnce => self.sleep_once(cx)?,
            Does::KeepsACpu => {
                keeps_no_memory(cx);
                IS_KEPT.store(true, Release);
                spin_until(|| !KEEPS.load(Acquire) || RUNS_ON.load(Acquire) != NOWHERE)
            }
            Does::SleepAndCompute => {
                // Somebody keeps the other CPU. So whoever we wake can only go on here.
                self.sleep_once(cx)?;
                load_code(cx, toy!("toy_spins"))?;
                RUNS_ON.store(Cpu::cpu().id.0, Release);
                return Ok(());
            }
            Does::End(why) => return Err(why),
            Does::Panic => panic!("a program's thread gives up"),
            Does::EndInOrder => {}
            Does::Calls => {
                CALLS_UNTIL.store(too_late().0, Relaxed);
                return load_code(cx, toy!("toy_calls"));
            }
            Does::Listen(calls) => {
                let me = cx.thread().clone();
                turn().with(&mut cx.at, |turn, _| turn.1 = Some(me));
                CALLS_UNTIL.store(too_late().0, Relaxed);
                let code = if calls {
                    toy!("toy_calls")
                } else {
                    toy!("toy_spins")
                };
                return load_code(cx, code);
            }
            Does::SetsATime(_) | Does::SetsItsEnd(_) => {
                return load_code(cx, toy!("toy_computes"));
            }
            Does::SharesAClock(0) => {
                let (clock, bell) = (Machine::clock(), new_bell(&mut cx.at, bells(), false));
                ring_at(&mut cx.at, &bell, clock, Cpu::now());
                CLOCK.store(ptr::from_ref(clock).cast_mut(), Release);
                meet();
                // Nobody looks at that clock before the other one is done.
                meet()
            }
            Does::SharesAClock(_) => {
                meet();
                let bell = new_bell(&mut cx.at, bells(), false);
                // SAFETY: the other one has left it before they met, and no clock ever goes away.
                let clock = unsafe { &*CLOCK.load(Acquire) };
                ring_at(&mut cx.at, &bell, clock, Cpu::now());
                meet()
            }
            Does::LeavesATime => {
                let bell = NonNull::new(LEFT_BELL.load(Acquire)).expect("a bell");
                // SAFETY: the first thread has left it there for us, with a count.
                let bell = unsafe { Ref::from_raw(bell) };
                // If an alarm from an old slice were still set, it would ring early, and that would end the wait that `quiet` looks
                // for.
                outlast_the_alarm(cx);
                let far = Ticks(Cpu::now().0 + 30 * record().counter_hz);
                ring_at(&mut cx.at, &bell, Machine::clock(), far);
                NOBODYS_TIME.store(far.0, Release)
            }
            Does::OutlastsItsAlarm => outlast_the_alarm(cx),
            Does::PassBesideAnAlarm => {
                let bell = Ref::new(&mut cx.at, bells(), Bell::new(false))?;
                while HOLDS.load(Relaxed) {
                    let soon = Ticks(Cpu::now().0 + RINGS_AFTER.load(Relaxed));
                    ring_at(&mut cx.at, &bell, Machine::clock(), soon);
                    self.pass(cx, 0)?
                }
            }
            Does::TellsNobody => {
                // SAFETY: the first thread has made it, and it stays.
                let lost = unsafe { &*LOST.load(Acquire) };
                // Whoever asks and finds nothing is in the queue before this lock opens again.
                spin_until(|| lost.with(&mut cx.at, |lost, _| lost.0.load(Relaxed)) > 0);
                IT_CAME.store(true, Relaxed)
            }
            Does::SleepsAsLong(times) => {
                for _ in 0..times {
                    meet_or_sleep(&mut cx.at, &cx.me);
                    meet_or_sleep(&mut cx.at, &cx.me);
                    sleep_until(&mut cx.at, &cx.me, Ticks(WAKES.load(Relaxed)));
                    assert!(!LOOKING.load(Acquire), "{STAYS}")
                }
            }
        }
        Err(StartError::BadProgram)
    }
    /// Only [`Does::Calls`], [`Does::Listen`], [`Does::SetsATime`] and [`Does::SetsItsEnd`] ever make one.
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        if let Some(rings) = &self.rings {
            return self.set_a_time(cx, rings);
        }
        assert!(GOES_ON.load(Relaxed), "a killed program goes on");
        assert!(
            Cpu::now().0 < CALLS_UNTIL.load(Relaxed),
            "a program makes calls, and whoever is to end it still sleeps"
        );
        let here = Cpu::cpu().id.0;
        // First, because whoever keeps the other CPU leaves it at the second, and then we may go there.
        let _ = BEGAN_ON.compare_exchange(NOWHERE, here, Relaxed, Relaxed);
        if RUNS_ON.swap(here, Release) == NOWHERE {
            Cpu::alarm(Some(Cpu::now()))
        }
        let exits = turn().try_now(&mut cx.at, &0).is_some();
        let stays = |who| {
            if WHO_STAYS.load(Acquire) == who {
                HAS_STAYED.store(true, Release);
                spin_until(|| WHO_STAYS.load(Acquire) == NOBODY_STAYS)
            }
        };
        if exits {
            stays(WHO_IS_ABOUT_TO);
            loiter(EXITS_LATER.load(Relaxed));
            cx.end_process(SEVEN);
            stays(WHO_EXITS)
        } else {
            stays(WHO_DOESNT)
        }
    }
    fn trouble(&self, _: &mut Cx<'_, Machine>, _: Trouble) {
        unreachable!()
    }
    fn attention(&self, cx: &mut Cx<'_, Machine>, bits: Alerts) {
        turn().with(&mut cx.at, |turn, _| turn.0 = FIRST);
        if bits.has(SLEEP) {
            let end = turn().wait(&mut cx.at, &cx.me, 0, Until::default());
            assert!(matches!(end, Err(Ended::Killed(_))), "{end:?}");
            GOES_ON.store(false, Relaxed)
        } else {
            assert_eq!(bits, Alerts::NONE.with(RING))
        }
    }
    fn ending(&self, cx: &mut Exiting<'_, Machine>) {
        if let Some(mark) = self.mark(&mut cx.at()) {
            note_step(1);
            drop(mark)
        }
    }
}
impl ProcessRole<Machine> for Role {
    fn ending(&self, cx: &mut LastOut<'_, Machine>, _: End) {
        if let Some(mark) = self.mark(&mut cx.at()) {
            loiter(LONG);
            note_step(3);
            // The space has gone before this, or whoever hears of the end from us still finds its pages. Nobody else
            // has any frames.
            if left(Count::FrameOut, Count::FrameBack) > 0 {
                note_step(9)
            }
            drop(mark)
        }
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        if BREAKS_ITS_LAW.load(Relaxed) {
            return Err(Finding("a law of this process's own doesn't hold"));
        }
        Ok(())
    }
    fn describe(&self, out: &mut StallReport) {
        write!(out, "a process of the rows'").expect("room for that")
    }
}
