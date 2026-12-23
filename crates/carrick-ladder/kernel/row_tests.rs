//! The tests of `kernel/rows.rs`. The machine's first thread runs each, and launches the programs that it
//! needs. Those of the toy are machine code, from `programs/`. Those of this file's own personality do most
//! things in `load`, where a program has a thread, a process and an empty space.
use carrick_arch::{Arch, CpuHead, CpuId, Frame, KernelStack, PAGE};
use carrick_bare::Shared;
#[cfg(target_arch = "aarch64")]
use carrick_cpu_arm64::note;
#[cfg(target_arch = "x86_64")]
use carrick_cpu_x86::note;
use carrick_kernel::{
    AllIdle, Ask, Cx, Exiting, Finding, Kernel, Kill, Kinds, LastOut, Launch, Personality, Process,
    ProcessRole, Real, Roles, StallReport, Thread, ThreadRole, Trouble, drain_here, panicked,
    run_with,
};
use carrick_ladder::{
    kernels::ROWS,
    meeting::Meeting,
    one_each::Cpu,
    toy::{TOY, Toy, load_code},
};
use carrick_mem::{Array, Bytes, Counted, NoMemory, Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{
    Alert, Alerts, At, Clock, Current, Drain, Ended, Gate, Law, Level, Locked, Node, ObjectL,
    Observer, Platform, SpinLock, State, Ticks, TimerL, Timers, Top, Until,
};
use carrick_wire::{
    BootRecord, Count, Cursor, ElfNote, End, Event, How, PersonalityName, StartError, TraceRing,
    bytes_of,
};
use core::{
    cell::Cell,
    fmt::Write as _,
    hint::{black_box, spin_loop},
    mem,
    panic::PanicInfo,
    ptr::{self, null_mut},
    sync::atomic::{
        AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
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
    if test() == "a_panic_before_the_kernel_exists_is_recorded" && cpu == CpuId(0) {
        panic!("nothing is here yet")
    }
    run_with::<Cpu>(record, cpu, add, first, quiet)
}
fn add(kinds: &mut Kinds<Machine>, at: &mut At<'_, Top>) -> Result<(), NoMemory> {
    let turn = Machine::memory().keep(at, Gate::new(Turn(0, None, None)))?;
    TURN.store(ptr::from_ref(turn).cast_mut(), Relaxed);
    let bells = Pool::listed::<Machine, _>(at)?;
    let bells = Machine::memory().keep(at, bells)?;
    BELLS.store(ptr::from_ref(bells).cast_mut(), Relaxed);
    kinds.add(at, Rows::new())?;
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
static NOTE: ElfNote = note([ROW, TOY, NOBODY, NOBODY]);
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
    match test {
        "each_cpu_ran_a_thread" => (1..rounds()).for_each(|_| row.each_cpu_runs_one()),
        "two_threads_pass_a_token" => row.two_threads_pass_a_token(),
        "a_load_that_fails_ends_the_process" => row.a_load_that_fails_ends_the_process(),
        "a_launch_without_memory" => row.a_launch_without_memory(),
        "a_process_ends_in_order" => row.a_process_ends_in_order(),
        "a_panic_is_recorded" => row.together([Does::Panic, Does::End(StartError::BadProgram)]),
        "nothing_is_left_after_a_program" => row.nothing_is_left_after_a_program(),
        "an_idle_cpu_keeps_no_space" => row.an_idle_cpu_keeps_no_space(),
        "a_wait_ends_in_time_on_an_idle_cpu" => row.a_wait_ends_in_time_on_an_idle_cpu(),
        "an_earlier_time_moves_the_alarm" => row.an_earlier_time_moves_the_alarm(),
        "a_busy_lock_is_left_to_whoever_waits" => row.a_busy_lock_is_left_to_whoever_waits(),
        "two_programs_pass_a_token" => row.two_programs_pass_a_token(),
        "a_fault_ends_only_its_program" => row.a_fault_ends_only_its_program(),
        "a_program_keeps_its_registers" => row.a_program_keeps_its_registers(),
        "a_deadline_passes_while_a_program_runs" => row.a_deadline_passes_while_a_program_runs(),
        "a_kill_ends_a_program" => row.a_kill_ends_a_program(),
        "a_kill_finds_a_program_at_its_new_cpu" => row.a_kill_finds_a_program_at_its_new_cpu(),
        "killed_programs_leave_the_token" => row.killed_programs_leave_the_token(),
        "a_call_ends_its_own_program" => row.a_call_ends_its_own_program(),
        "the_first_to_end_a_process_wins" => row.the_first_to_end_a_process_wins(),
        "an_alert_reaches_a_program" => row.an_alert_reaches_a_program(),
        "a_call_sets_a_time" => row.a_call_sets_a_time(),
        "a_time_on_another_cpus_clock" => row.together([0, 1].map(Does::SharesAClock)),
        "the_idle_check_names_a_lost_wake" => row.the_idle_check_names_a_lost_wake(),
        "the_idle_check_counts_every_object" => row.the_idle_check_counts_every_object(),
        "the_idle_check_counts_no_object_twice" => row.the_idle_check_counts_no_object_twice(),
        "the_idle_check_asks_each_process" => row.the_idle_check_asks_each_process(),
        "the_idle_check_looks_at_the_memory" => row.the_idle_check_looks_at_the_memory(),
        "the_idle_check_measures_each_cpus_own_stack" => {
            row.the_idle_check_measures_each_cpus_own_stack()
        }
        "nobody_leaves_idle_during_the_check" => row.nobody_leaves_idle_during_the_check(),
        "a_late_nudge_waits_for_the_check" => row.a_late_nudge_waits_for_the_check(),
        other => panic!("{other} isn't in this kernel file"),
    }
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
            2 => self.together([(); 2].map(|()| Does::Meet)),
            4 => self.together([(); 4].map(|()| Does::Meet)),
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
                (StartError::SharedPage, How::Killed),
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
    /// It fails at each place where it can, and `quiet` sees whether it has left anything behind.
    fn a_launch_without_memory(&mut self) {
        self.wait_for_stacks(OURS);
        let mut all = Hoard::new(self.at);
        // A frame for its space, one for each page of its stack, and one for the table that maps those.
        let frames = 1 + KernelStack::PAGES + 1;
        for few in 0..frames {
            all.leave(self.at, few, 0, None);
            let failed = self.launch_or_fail();
            assert!(failed.is_some(), "with {few} frames it doesn't fail");
        }
        all.leave(self.at, frames, 0, None);
        assert_eq!(self.launch_or_fail(), None, "it needs no more");

        // The rest are pieces of the heap, of any size. One that is missing isn't missed if there is a frame
        // to cut. The space takes the only one. The stack comes last, and there is a spare one.
        let mut places = 0;
        for frames in [0, 1] {
            for size in 0..Hoard::SIZES {
                for few in 0..Hoard::ENOUGH {
                    all.leave(self.at, frames, 1, Some((size, few)));
                    places |= self.launch_or_fail().map_or(0, |place| 1 << place);
                }
            }
        }
        // Its payload, both roles, the space's frame and the space, the process and the thread.
        assert_eq!(places, 0b111_1111, "a launch has failed at these places");
        all.give_back(self.at);
        round_done()
    }
    /// If it fails, says at which place: how much the launch had got by then.
    fn launch_or_fail(&mut self) -> Option<u64> {
        let stacks = left(Count::StackOut, Count::StackBack);
        let got = || total(Count::PieceOut) + total(Count::FrameOut);
        let before = got();
        let does = Does::End(StartError::BadProgram).words();
        let Ok(payload) = Bytes::new(self.at, bytes_of(&does)) else {
            return Some(0);
        };
        let what = Launch {
            personality: ROW,
            payload,
            stdio: [None, None, None],
        };
        match self.kernel.launch(self.at, what) {
            Ok(process) => {
                self.end_of(&process);
                self.wait_for_stacks(stacks);
                None
            }
            Err(why) => {
                assert_eq!(why, StartError::NoMemory);
                Some(got() - before)
            }
        }
    }
    /// Each step takes note, and the slow ones wait a little before that. So if anybody could see the process
    /// closed too early, we do: the other CPU has woken us by then.
    fn a_process_ends_in_order(&mut self) {
        for _ in 0..rounds() {
            let process = self.launch(Does::EndInOrder);
            self.end_of(&process);
            let steps = ENDED.swap(0, Acquire);
            assert_eq!(steps, 1234, "it was closed after these steps");
            round_done()
        }
    }
    /// Until no more than these are out, without sleeping. A process can be closed a moment before its thread
    /// has left its stack.
    fn wait_for_stacks(&self, out: u64) {
        while left(Count::StackOut, Count::StackBack) > out {
            spin_loop()
        }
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
                self.wait_for_stacks(OURS);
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
            ring_at(self.at, &bell, Machine::clock(), other);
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
        let ms = record().counter_hz / 1_000;
        let (mut far, mut in_time, mut quickest) = (10 * ms, 0, u64::MAX);
        for _ in 0..rounds() {
            let now = Cpu::now().0;
            let (half, later) = (Ticks(now + far / 2), Ticks(now + far));
            // This CPU's. In the first round we may change ours.
            let clock = Machine::clock();
            ring_at(self.at, &bell, clock, later);
            turn().with(self.at, |turn, _| turn.0 = 1);
            self.wait_for_turn(0);
            let soon = Ticks(Cpu::now().0 + ms / 10);
            self.sleep_until(soon);
            quickest = quickest.min(late(soon));
            let is_in_time = Cpu::now() < half;
            in_time += u32::from(is_in_time);
            // Or its alarm could still be set in the next round, and wake us there.
            self.sleep_until(later);
            clock.withdraw(self.at, &bell.node);
            // The host may hold a CPU up, and nobody knows for how long. So after a round in which we came too late the
            // later time is twice as far away, and a bit less after each other one. If nobody moves the alarm, we come
            // too late each time.
            far = if is_in_time {
                (far - far / 8).max(10 * ms)
            } else {
                far * 2
            };
            assert!(
                far < 1_000 * ms,
                "an earlier time waited for the later alarm: only {in_time} were in time"
            );
        }
        self.end_of(&other);
        shared().out[1].store(in_time.into(), Relaxed);
        shared().out[4].store(quickest * 1_000 / ms, Relaxed);
        // All that time would also hide an alarm that is always late. But no host holds us up each time.
        assert!(
            quickest < 5 * ms,
            "each alarm was late, the quickest by {} us",
            quickest * 1_000 / ms
        );
    }
    /// All other CPUs open a lock and want it again at once, all the while. We need it now and then.
    ///
    /// At first they only take it and open it. Later they keep it for 5 us, which is longer than anybody looks before
    /// getting in line. So when it opens, all who want it have waited for long.
    ///
    /// Every CPU counts its own waits. Only one that is further away from the others than they are from each other can
    /// be shut out, and nobody knows which one that is.
    fn a_busy_lock_is_left_to_whoever_waits(&mut self) {
        let lock = Machine::memory().keep(self.at, SpinLock::new());
        let lock: &'static SpinLock<Machine> = lock.expect("room for a lock");
        BUSY.store(ptr::from_ref(lock).cast_mut(), Release);
        // One for each of the other CPUs, because none of them ever sleeps.
        let others = [(); 3].map(|()| Cell::new(None));
        let others = &others[..record().cpus as usize - 1];
        for other in others {
            other.set(Some(self.launch(Does::KeepsALockBusy)))
        }
        while BUSY_CPUS.load(Relaxed) as usize != others.len() {
            spin_loop()
        }
        for round in 0..rounds() {
            let long = round >= rounds() / 2;
            BUSY_FOR.store(u64::from(long) * record().counter_hz / 200_000, Relaxed);
            let next = Cpu::now().0 + record().counter_hz / 20_000;
            while Cpu::now().0 < next {
                spin_loop()
            }
            takes_a_busy_lock(lock);
            round_done();
        }
        BUSY.store(null_mut(), Relaxed);
        for other in others {
            self.end_of(&other.take().expect("we have launched it"));
        }
        let most = MOST_TURNS.each_ref().map(|most| most.load(Relaxed));
        shared().out[1].store(most[0], Relaxed);
        shared().out[4].store(most[1], Relaxed);
        // A CPU is in line after 50 looks. Until then, others may have an empty lock at each of them, and one that they
        // keep ten times at most, if a look takes less than 1 us. Then each of the other three goes first once.
        let fair = most[0] <= 100 && most[1] <= 15;
        assert!(
            fair,
            "a CPU waits for a lock, and others have had it again {most:?} times"
        );
    }
    fn sleep_until(&mut self, deadline: Ticks) {
        sleep_until(self.at, self.me, deadline)
    }
    fn bell(&mut self, gives_turn: bool) -> Ref<Bell> {
        new_bell(self.at, bells(), gives_turn)
    }
    /// Something comes, and nobody tells the one who waits for it.
    fn the_idle_check_names_a_lost_wake(&mut self) {
        let lost = Gate::new(Lost(AtomicU32::new(0)));
        let lost: &Gate<Lost, ObjectL, Machine> =
            Machine::memory().keep(self.at, lost).expect("room");
        LOST.store(ptr::from_ref(lost).cast_mut(), Release);
        let _other = self.launch(Does::TellsNobody);
        let end = lost.wait(self.at, self.me, (), Until::default());
        panic!("it had a wake after all: {end:?}")
    }
    /// An object waits for a time, and only we know of it.
    fn the_idle_check_counts_every_object(&mut self) {
        let hidden = Machine::memory().keep(self.at, Pool::new::<Machine>());
        let bell = new_bell(self.at, hidden.expect("room"), false);
        let later = Ticks(Cpu::now().0 + record().counter_hz);
        ring_at(self.at, &bell, Machine::clock(), later);
        self.wait_for_turn(NOBODYS)
    }
    /// The same, and it is shown twice.
    fn the_idle_check_counts_no_object_twice(&mut self) {
        SHOWN_TWICE.store(true, Relaxed);
        let bell = self.bell(false);
        let later = Ticks(Cpu::now().0 + record().counter_hz);
        ring_at(self.at, &bell, Machine::clock(), later);
        self.wait_for_turn(NOBODYS)
    }
    /// Nobody waits in vain, but a process finds something wrong with itself.
    fn the_idle_check_asks_each_process(&mut self) {
        BREAKS_ITS_LAW.store(true, Relaxed);
        let _asleep = self.launch(Does::Pass(NOBODYS, 1));
        self.wait_for_turn(NOBODYS)
    }
    /// Both CPUs sleep until the same moment, and the last of them looks at everything until long after that. The
    /// other one wakes meanwhile. It has to stay.
    fn nobody_leaves_idle_during_the_check(&mut self) {
        let other = self.launch(Does::SleepsAsLong(rounds()));
        let (mut ahead, mut met) = (soon(), 0);
        for round in 0..rounds() {
            meet_or_sleep(self.at, self.me);
            // Both are awake, and have this long to go to sleep. How long they need is up to the host: it may run
            // both CPUs on one of its own, in turns. So after a round in which one came too late they get twice
            // as long, and a bit less after each other one.
            let before = mem::replace(&mut met, MET.load(Relaxed));
            ahead = if round > 0 && met == before {
                ahead * 2
            } else {
                (ahead - ahead / 8).max(soon())
            };
            assert!(ahead < record().counter_hz, "one is too late each time");
            AHEAD.store(ahead, Relaxed);
            WAKES.store(Cpu::now().0 + ahead, Relaxed);
            meet_or_sleep(self.at, self.me);
            self.sleep_until(Ticks(WAKES.load(Relaxed)));
            assert!(!LOOKING.load(Acquire), "{STAYS}")
        }
        self.end_of(&other);
        let met = MET.load(Relaxed);
        shared().out[1].store(met.into(), Relaxed);
        assert!(met > rounds() / 2, "they met only {met} times");
    }
    /// Everybody who waits does so rightly, but some thread has nearly filled its stack.
    fn the_idle_check_looks_at_the_memory(&mut self) {
        let stacks = &Machine::memory().stacks;
        let stack = stacks.take(self.at).expect("a stack");
        // SAFETY: as deep as 12 KiB and one word. It is ours, and nobody runs on it.
        unsafe { stack.lowest().add(PAGE - 8).cast().write(7_u64) };
        stacks.give(&mut self.at.lend(), stack);
        self.wait_for_turn(NOBODYS)
    }
    /// The same for a CPU's own stack. An object that waits for a time hears of it there, while the CPU has nothing
    /// to do. The other CPU goes to sleep after that, so it's the one that looks.
    fn the_idle_check_measures_each_cpus_own_stack(&mut self) {
        GOES_DEEP.store(true, Relaxed);
        let _awake = self.launch(Does::OutlastsTheBell);
        spin_until(|| RUNS_ON.load(Acquire) != NOWHERE);
        let bell = self.bell(false);
        let soon = Ticks(Cpu::now().0 + record().counter_hz / 100);
        ring_at(self.at, &bell, Machine::clock(), soon);
        self.wait_for_turn(NOBODYS)
    }
    /// Somebody tells a thread something, and the interrupt is late: the thread has heard it by itself, and its CPU
    /// sleeps. So that CPU wakes, though nobody has taken it off the list of those that sleep. And just then
    /// another one looks at everything. The check itself sends the interrupt, so they meet each time.
    fn a_late_nudge_waits_for_the_check(&mut self) {
        for n in 1..=rounds() {
            while NUDGES.load(Relaxed) < n {
                NUDGE_IS_LATE.store(true, Relaxed);
                self.sleep_until(Ticks(Cpu::now().0 + soon()));
            }
            round_done();
        }
    }

    fn two_programs_pass_a_token(&mut self) {
        let ends = self.toys([toy!("toy_token"); 2]);
        assert_eq!(ends, [WELL; 2], "how the programs left");
    }
    /// The other two pass a token all the while.
    fn a_fault_ends_only_its_program(&mut self) {
        // First each alone, so that there is a CPU for us if nobody hears of the fault.
        for code in [toy!("toy_lost"), toy!("toy_undefined")] {
            let process = self.toy(code);
            assert_eq!(self.end_in_time(&process), FAULTED, "how the program left");
        }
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
    /// nobody but that program's own thread could hear the alarm. And that rings too early at first.
    fn a_deadline_passes_while_a_program_runs(&mut self) {
        let mut latest = 0;
        for _ in 0..rounds() {
            loop {
                shared().out[1].fetch_add(1, Relaxed);
                RUNS_ON.store(NOWHERE, Relaxed);
                // Or it would end at its first call, and nothing would run while we sleep.
                self.give_turn_to(NOBODYS);
                let process = self.launch(Does::Calls);
                let here = Cpu::cpu().id.0;
                let deadline = Ticks(Cpu::now().0 + record().counter_hz / 2_000);
                self.sleep_until(deadline);
                let late = late(deadline);
                let there = RUNS_ON.load(Relaxed);
                self.give_turn_to(0);
                assert_eq!(self.end_of(&process), SEVEN);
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

    /// Wherever it is when the kill comes.
    fn a_kill_ends_a_program(&mut self) {
        for n in 0..rounds() {
            // It waits for the token, which nobody else will ever pass on.
            let waits = self.toy(toy!("toy_passes"));
            self.has_loaded(&waits);
            self.kill(&waits, n);
            // It never calls, so only an interrupt gets its CPU back.
            let computes = self.toy(toy!("toy_spins"));
            self.has_loaded(&computes);
            self.kill_it_computes(&computes, n);
            // It loads, and waits meanwhile.
            let loads = self.launch(Does::SleepOnce);
            self.wait_for_turn(FIRST);
            self.give_turn_to(NOBODYS);
            self.kill(&loads, n);
            let loaded = loads.loaded(self.at, self.me, Until::default());
            let loaded = loaded.expect("nobody kills the first thread");
            assert_eq!(loaded, Err(StartError::Killed));
            // Perhaps it hasn't even begun.
            let new = self.toy(toy!("toy_spins"));
            self.kill_it_computes(&new, n);
            round_done();
        }
    }
    /// After a while that is different in each round.
    fn kill(&mut self, process: &Process<Machine>, n: u32) {
        loiter(n as i32 % 64 * 64);
        process.end(self.at, Kill::Asked);
        assert_eq!(self.end_of(process), KILLED, "how a killed program ended");
    }
    /// The same for a program that may be computing.
    fn kill_it_computes(&mut self, process: &Process<Machine>, n: u32) {
        loiter(n as i32 % 64 * 64);
        process.end(self.at, Kill::Asked);
        assert_eq!(
            self.end_in_time(process),
            KILLED,
            "how a killed program ended"
        );
    }
    /// It sleeps on our CPU, goes on at the other one, and computes there. So nobody gets it back but an
    /// interrupt at its new CPU. In some rounds the kill comes just before it begins to compute.
    fn a_kill_finds_a_program_at_its_new_cpu(&mut self) {
        for n in 0..rounds() {
            loop {
                shared().out[1].fetch_add(1, Relaxed);
                RUNS_ON.store(NOWHERE, Relaxed);
                let process = self.launch(Does::SleepAndCompute);
                self.wait_for_turn(FIRST);
                let here = Cpu::cpu().id.0;
                let slept_here = SLEPT_ON.load(Relaxed) == here;
                self.give_turn_to(0);
                if slept_here {
                    // We keep our CPU, so only the other one can take it.
                    spin_until(|| RUNS_ON.load(Acquire) != NOWHERE);
                    assert_ne!(RUNS_ON.load(Relaxed), here, "it hasn't moved");
                }
                self.kill_it_computes(&process, n);
                self.give_turn_to(NOBODYS);
                if slept_here {
                    break;
                }
            }
            round_done();
        }
    }
    /// Three programs on two CPUs pass a token when the kills come. One may just have got it, or be the next.
    fn killed_programs_leave_the_token(&mut self) {
        for n in 0..rounds() {
            let all = [(); 3].map(|()| self.toy(toy!("toy_passes")));
            all.iter().for_each(|process| self.has_loaded(process));
            loiter(n as i32 % 256 * 16);
            for process in &all {
                process.end(self.at, Kill::Asked)
            }
            for process in &all {
                assert_eq!(self.end_of(process), KILLED, "how a killed program ended");
            }
            round_done();
        }
        // None of them has taken it along.
        let ends = self.toys([toy!("toy_keeps"); 2]);
        assert_eq!(ends, [WELL; 2], "how the programs left");
    }
    /// A kill, and its own exit.
    fn the_first_to_end_a_process_wins(&mut self) {
        for n in 0..rounds() {
            let process = self.launch(Does::Calls);
            self.has_loaded(&process);
            self.give_turn_to(0);
            loiter(n as i32 % 256 * 16);
            process.end(self.at, Kill::Asked);
            process.end(self.at, Kill::OutOfMemory);
            let end = self.end_of(&process);
            match end {
                KILLED => shared().out[1].fetch_add(1, Relaxed),
                SEVEN => shared().out[4].fetch_add(1, Relaxed),
                _ => panic!("the first one to end it hasn't won: {end:?}"),
            };
            // It's over, and stays so.
            process.end(self.at, Kill::OutOfMemory);
            assert_eq!(self.end_of(&process), end, "it has ended twice");
            self.give_turn_to(NOBODYS);
            round_done();
        }
    }
    fn an_alert_reaches_a_program(&mut self) {
        for n in 0..rounds() {
            // Its program never calls, so only an interrupt gets it here.
            let (process, thread) = self.listener(false);
            thread.post(self.at, RING);
            self.wait_for_turn(FIRST);
            self.kill_it_computes(&process, n);
            // Its role is still busy with an alert when the kill comes.
            let (process, thread) = self.listener(true);
            thread.post(self.at, SLEEP);
            self.wait_for_turn(FIRST);
            self.kill(&process, n);
            round_done();
        }
    }
    fn listener(&mut self, calls: bool) -> (Ref<Process<Machine>>, Ref<Thread<Machine>>) {
        GOES_ON.store(true, Relaxed);
        self.give_turn_to(NOBODYS);
        let process = self.launch(Does::Listen(calls));
        self.has_loaded(&process);
        let thread = turn().with(self.at, |turn, _| turn.1.take());
        (process, thread.expect("it has left itself there"))
    }
    fn give_turn_to(&mut self, who: u32) {
        turn().with(self.at, |turn, _| turn.0 = who)
    }
    /// A program's first call has an object wait for a time, and the program computes until long after that.
    fn a_call_sets_a_time(&mut self) {
        for n in 0..rounds() {
            RANG.store(false, Relaxed);
            HAS_SET.store(false, Relaxed);
            let process = self.launch(Does::SetsATime(n % 3));
            assert_eq!(self.end_of(&process), WELL);
            round_done();
        }
        let tried = shared().out[1].load(Relaxed);
        assert!(tried > 0, "whoever has set a time doesn't try for a lock");
    }
    /// A program's first call has an object wait for a time, and that one ends the program: on the call's way
    /// back, or while it computes. Whoever ends it is on its own CPU, so nobody sends an interrupt.
    fn a_call_ends_its_own_program(&mut self) {
        for n in 0..rounds() {
            HAS_SET.store(false, Relaxed);
            let process = self.launch(Does::SetsItsEnd(n % 3));
            assert_eq!(self.end_of(&process), KILLED, "how a killed program ended");
            round_done();
        }
    }
}
/// Its role takes note.
const RING: Alert = Alert::new(1);
/// Its role takes note, and waits for something that never comes.
const SLEEP: Alert = Alert::new(2);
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
    clock.enrol(at, bell, |bell: &Bell| &bell.node, when)
}
impl Observer<Clock> for Bell {
    type Ref = Ref<Bell>;
    fn granted(bell: &Ref<Bell>, at: &mut At<'_, Drain>, (): ()) {
        RANG.store(true, Relaxed);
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

/// Memory that a row has taken, so that nobody else gets it.
struct Hoard {
    frames: Array<Counted<Machine>, Machine>,
    stacks: Array<KernelStack, Machine>,
    /// Pieces of the heap, 64 bytes long, 128, and so on up to a page.
    pieces: [Array<Bytes<Machine>, Machine>; Hoard::SIZES],
}
impl Hoard {
    const SIZES: usize = 7;
    /// More pieces than a launch needs of any size.
    const ENOUGH: usize = 8;
    fn new(at: &mut At<'_, Top>) -> Hoard {
        let mut all = Hoard {
            frames: Array::new(),
            stacks: Array::new(),
            pieces: [const { Array::new() }; Hoard::SIZES],
        };
        let frames = (record().ram_len / PAGE as u64) as usize;
        all.frames.reserve(at, frames).expect("room for the frames");
        all.stacks.reserve(at, 64).expect("room for the stacks");
        for pieces in &mut all.pieces {
            pieces.reserve(at, 1_024).expect("room for the pieces")
        }
        all
    }
    /// Takes all that there is, and then leaves just so much: these frames, these stacks, and enough pieces of
    /// all sizes but one.
    fn leave(
        &mut self,
        at: &mut At<'_, Top>,
        frames: usize,
        stacks: usize,
        short: Option<(usize, usize)>,
    ) {
        static ZEROS: [u8; PAGE] = [0; PAGE];
        let memory = Machine::memory();
        drain_here::<Machine>(&mut at.lend());
        while let Ok(frame) = memory.frames.take(at) {
            self.frames
                .push(frame)
                .ok()
                .expect("no more than there are")
        }
        // Without a frame, nobody can make a new stack or a new piece.
        while let Ok(stack) = memory.stacks.take(at) {
            self.stacks.push(stack).expect("room")
        }
        for (size, pieces) in self.pieces.iter_mut().enumerate() {
            while let Ok(piece) = Bytes::new(at, &ZEROS[..64 << size]) {
                pieces.push(piece).ok().expect("room")
            }
            let few = short.filter(|short| short.0 == size);
            (0..few.map_or(Hoard::ENOUGH, |short| short.1)).for_each(|_| drop(pieces.pop()))
        }
        (0..frames).for_each(|_| drop(self.frames.pop().expect("a frame")));
        for _ in 0..stacks {
            memory
                .stacks
                .give(&mut at.lend(), self.stacks.pop().expect("a stack"))
        }
        drain_here::<Machine>(&mut at.lend())
    }
    fn give_back(mut self, at: &mut At<'_, Top>) {
        while let Some(stack) = self.stacks.pop() {
            Machine::memory().stacks.give(&mut at.lend(), stack)
        }
    }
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
    type Want = u32;
    type Got = ();
    const NAME: &'static str = "the token";
    fn ready(&self, who: &u32) -> bool {
        self.0 == *who
    }
    fn take(&mut self, _: &u32) {}
}
/// How often somebody has asked whether it's there.
struct Lost(AtomicU32);
/// Outside of the gate, so that somebody can change it without the law.
static IT_CAME: AtomicBool = AtomicBool::new(false);
impl State for Lost {
    type Want = ();
    type Got = ();
    const NAME: &'static str = "what nobody tells it of";
    fn ready(&self, _: &()) -> bool {
        self.0.fetch_add(1, Relaxed);
        IT_CAME.load(Relaxed)
    }
    fn take(&mut self, _: &()) {}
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

/// The thread that last did [`Does::Meet`] on each CPU.
static MET_ON: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// The CPU where a program last did [`Does::SleepOnce`].
static SLEPT_ON: AtomicU32 = AtomicU32::new(0);
/// The CPU where a program of [`Does::Calls`] was last heard of, or where one has loaded that computes.
static RUNS_ON: AtomicU32 = AtomicU32::new(NOWHERE);
const NOWHERE: u32 = u32::MAX;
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

/// Keeps this CPU until another one has done something.
fn spin_until(mut done: impl FnMut() -> bool) {
    let too_late = too_late();
    while !done() {
        assert!(Cpu::now() < too_late, "{ONE_WAITS}");
        spin_loop()
    }
}
const ONE_WAITS: &str = "one waits, and no CPU takes the other";
static HERE: Meeting = Meeting::new();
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
    fn role(&'static self, at: &mut At<'_, Top>, does: Does, step: u32) -> Result<Role, NoMemory> {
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
}
impl Personality<Machine> for Rows {
    fn name(&self) -> PersonalityName {
        ROW
    }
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
    /// A program that has done all it does here says that it never loaded.
    fn load(&self, cx: &mut Cx<'_, Machine>, what: &Launch<Machine>) -> Result<(), StartError> {
        match Does::read(&what.payload) {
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
            Does::Pass(who, times) => (0..times).try_for_each(|_| self.pass(cx, who))?,
            Does::PassAwake(who, times) => (0..times).for_each(|_| self.pass_awake(cx, who)),
            Does::SleepOnce => self.sleep_once(cx)?,
            Does::SleepAndCompute => {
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
        if RUNS_ON.swap(Cpu::cpu().id.0, Relaxed) == NOWHERE {
            Cpu::alarm(Some(Cpu::now()))
        }
        if turn().try_now(&mut cx.at, &0).is_some() {
            cx.end_process(SEVEN)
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
            // The space goes here, unless somebody still has it. Nobody else has any frames.
            drain_here::<Machine>(&mut cx.at());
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
