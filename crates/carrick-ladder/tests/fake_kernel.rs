//! The whole kernel on the fake CPU: its scheduler, its clocks and its idle check, with real threads.
use carrick_arch::{Arch, CpuId, Frame, HaltCode, PAGE, Ticks, UserVa};
use carrick_kernel::{
    AllIdle, Ask, Cx, Exiting, Finding, Kernel, Kill, Kinds, LastOut, Launch, LeftAt, Named,
    Personality, Process, ProcessRole, Real, Roles, StallReport, Stream, ThreadRole, Trouble,
    drain_here,
    lookout::{Awaits, There},
    run, run_with,
    shown::{Comes, Rests, Shown, Wants, Watching},
};
use carrick_ladder::{
    alone::{alone, stops},
    barrier::Barrier,
    fake_cpu::{Asked, FakeCpu, Setup, Step},
    hosted::{DONE, EXITED, LEAVE, boot_with, code, kill, launch_as, refused, stop},
    toy::load_code,
};
use carrick_machine::Noted;
use carrick_mem::{
    Bytes, Counted, Pool, Pooled, Ref, STEPS_IN_ONE_HOLD, STEPS_OF_A_LOOK, Space, Sys, TakeError,
    Transfer, UserRange, as_dyn,
};
use carrick_sync::{
    Alerts, At, ContainerL, Current, Drain, Ended, Errand, Gate, Law, Level, Locked, Node, ObjectL,
    Observer, Platform, State, Top, Until,
};
use carrick_wire::{
    Atomics, BootRecord, Count, CrashRecord, End, EndOfSleep, Entry, Event, HostError, How, JobId,
    News, Offer, PersonalityName, Reply, Request, StartError, TraceRing,
};
use std::{
    cell::Cell,
    hint::spin_loop,
    iter,
    mem::take,
    ptr::NonNull,
    sync::{
        LazyLock, Mutex, OnceLock,
        atomic::{
            AtomicBool, AtomicU32, AtomicU64, AtomicUsize,
            Ordering::{AcqRel, Acquire, Relaxed, Release},
            fence,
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
    /// Before a program goes on behind another turn of its CPU.
    comes_back: fn(&mut Cx<'_, Machine>, LeftAt) -> bool,
    /// What becomes of a fault that the core can't resolve.
    trouble: fn(&mut Cx<'_, Machine>, Trouble),
    /// On a program's last thread, once its memory has gone.
    ending: fn(&mut LastOut<'_, Machine>),
    audit: fn(),
    cpus: u32,
    runs_clock: bool,
}
/// What most tests have in common.
const PLAIN: Test = Test {
    first: |_| {},
    begins: |_| {},
    program: |_, _| Err(StartError::BadProgram),
    call: |_| unreachable!("no program ever loads"),
    comes_back: |_, _| false,
    trouble: |_, _| unreachable!("no program makes a mistake"),
    ending: |_| {},
    audit: || {},
    cpus: 2,
    runs_clock: false,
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
            payload: Bytes::new(self.at, &[number])
                .and_then(|payload| payload.share(self.at))
                .expect("room"),
            stdio: [None, None, None],
            image: None,
            most_threads: None,
        };
        self.kernel.launch(self.at, NAME, what).expect("a program")
    }
    fn end_of(&mut self, process: &Process<Machine>) -> End {
        let end = process.closed(self.at, self.me, Until::default());
        end.expect("nobody kills the first thread")
    }
}

/// Runs the kernel with these, until its first thread is done and nobody has anything to do.
fn runs(name: &str, it: Test) {
    alone(name, || boots(it))
}
/// The same, in a process that is there for it alone.
fn boots(it: Test) {
    let cpus = it.cpus;
    assert!(TEST.set(it).is_ok(), "one test in a process");
    let setup = Setup {
        cpus,
        ram: 16 << 20,
        drain: |_| unreachable!("the kernel has its own"),
    };
    let (code, _) = FakeCpu::boot(setup, |record, cpu| {
        if cpu == CpuId(0) && test().runs_clock {
            FakeCpu::let_the_clock_run()
        }
        RECORD.get_or_init(|| record);
        run_with::<FakeCpu>(record, cpu, add, first, quiet)
    });
    assert_eq!(code, HaltCode::DONE, "{}", last_words());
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
fn add(kinds: &mut Kinds<Machine>, at: &mut At<'_, Top>) -> Result<(), TakeError> {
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
impl Named for Hosted {
    const NAME: PersonalityName = NAME;
}
impl Personality<Machine> for Hosted {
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
    fn load(&self, cx: &mut Cx<'_, Machine>, payload: &Bytes<Machine>) -> Result<(), StartError> {
        (test().program)(cx, payload[0])
    }
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        (test().call)(cx)
    }
    fn trouble(&self, cx: &mut Cx<'_, Machine>, trouble: Trouble) {
        (test().trouble)(cx, trouble)
    }
    fn attention(&self, _: &mut Cx<'_, Machine>, _: Alerts) {
        unreachable!("nobody posts one")
    }
    fn comes_back(&self, cx: &mut Cx<'_, Machine>, left_at: LeftAt) -> bool {
        (test().comes_back)(cx, left_at)
    }
    fn ending(&self, _: &mut Exiting<'_, Machine>) {}
}
impl ProcessRole<Machine> for Role {
    fn ending(&self, last: &mut LastOut<'_, Machine>, _: End) {
        (test().ending)(last)
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, _: &mut StallReport) {}
}

/// The next note of a CPU says what ended its sleep: its own alarm, or somebody who wakes it for nothing.
#[test]
fn a_note_says_what_ended_a_sleep() {
    const AN_HOUR: u64 = 3_600 * FakeCpu::HZ;
    static WAKES: AtomicU64 = AtomicU64::new(0);
    fn ends(from: &[u64], what: EndOfSleep) -> bool {
        let rings = each_cpus::<TraceRing>(|record| record.trace);
        rings.zip(from).any(|(ring, from)| {
            (*from..ring.next.load(Acquire)).any(|nth| {
                let entry = &ring.entries[nth as usize % ring.entries.len()];
                let event = entry.event.load(Relaxed);
                let has_it = event == Event::Switch as u32 || event == Event::Idle as u32;
                has_it && entry.b.load(Relaxed) == u64::from(what.0)
            })
        })
    }
    fn so_far() -> Vec<u64> {
        let rings = each_cpus::<TraceRing>(|record| record.trace);
        rings.map(|ring| ring.next.load(Acquire)).collect()
    }
    /// Waits until the other CPU sleeps, and has noted that. When it begins, it sleeps for a moment without a note.
    fn other_sleeps() -> CpuId {
        let other = CpuId(1 - FakeCpu::cpu().id.0);
        while so_far()[other.0 as usize] == 0 || !FakeCpu::sleeps(other) {
            thread::yield_now()
        }
        fence(Acquire);
        other
    }
    let it = Test {
        first: |row| {
            other_sleeps();
            let before = so_far();
            let wakes = FakeCpu::now().0 + AN_HOUR;
            WAKES.store(wakes, Release);
            sleep_until(row.at, row.me, wakes);
            // The alarm's CPU may have given us to this one. Then its next note is that it sleeps again.
            let other = other_sleeps();
            assert!(
                ends(&before, EndOfSleep::ALARM),
                "nobody says that its alarm ended the sleep"
            );
            let before = so_far();
            FakeCpu::wake(other);
            while so_far()[other.0 as usize] == before[other.0 as usize] {
                thread::yield_now()
            }
            assert!(
                ends(&before, EndOfSleep::WAKE),
                "nobody says that another CPU ended the sleep"
            )
        },
        // Every CPU has gone to sleep, so the alarm surely ends a sleep, and none that is over before it begins.
        audit: || {
            let wakes = WAKES.swap(0, Acquire);
            if wakes != 0 {
                FakeCpu::skip_to(Ticks(wakes))
            }
        },
        runs_clock: true,
        ..PLAIN
    };
    runs("a_note_says_what_ended_a_sleep", it)
}

/// Each `Idle` is followed by one note that says what ended the sleep, and no other one says it. The host ends some of them, and between
/// two sleeps the only CPU switches more than once.
#[test]
fn a_cause_is_said_once() {
    alone("a_cause_is_said_once", || {
        let mut host = boot_probe(1, 16 << 20);
        let sleeps = |host: &carrick_ladder::fake_cpu::Host| {
            let last = |all: &Vec<Noted>| all.last().map(|noted| noted.event);
            while host.trace().first().and_then(last) != Some(Event::Idle) {
                thread::yield_now()
            }
        };
        for job in 1..4 {
            assert!(host.wants_command());
            // Nothing else wakes it now, so it's surely the host.
            sleeps(&host);
            launch_as(&mut host, PROBE, job, [0, 0, 0], &[LOAD_FAILS]);
            let report = host.next_request().expect("a report");
            assert!(matches!(report.request, Request::Report { .. }));
            sleeps(&host);
            host.answer(report, DONE);
        }
        assert!(host.wants_command());
        sleeps(&host);
        let notes = host.trace().remove(0);
        let turns = notes
            .iter()
            .filter(|noted| matches!(noted.event, Event::Idle | Event::Switch));
        let turns: Vec<_> = turns.collect();
        let mut again = 0;
        for pair in turns.windows(2) {
            let [before, now] = pair else { unreachable!() };
            if before.event == Event::Idle {
                let end = EndOfSleep(now.and as u32);
                assert!(end.has(EndOfSleep::HOST), "the host ended it: {now:?}")
            } else {
                assert_eq!(now.and, 0, "it hasn't slept since: {before:?} {now:?}");
                again += u32::from(before.and != 0)
            }
        }
        assert!(again >= 3, "it never went on behind a sleep: {turns:?}");
        stop(host)
    })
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
    type Shared = ();
    type Want = u8;
    type Got = ();
    const NAME: &'static str = "the token";
    fn ready(&self, _: &(), who: &u8) -> bool {
        self.0 == *who
    }
    fn take(&mut self, _: &(), who: &u8) {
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

/// What a role looks at before its program goes on can take long, such as a page that has to come first. The thread is on another CPU then,
/// and what the role has found is about the old one. So it looks again, and only then the program goes on.
#[test]
fn a_look_on_another_cpu_doesnt_count() {
    const EXITED: End = End {
        how: How::Exited,
        code: 0,
    };
    const NOWHERE: u32 = u32::MAX;
    static LOOKED_ON: AtomicU32 = AtomicU32::new(NOWHERE);
    static IS_CALLED: AtomicBool = AtomicBool::new(false);
    static HAS_MOVED: AtomicBool = AtomicBool::new(false);
    let it = Test {
        first: |row| {
            let process = row.launch(0);
            assert_eq!(row.end_of(&process), EXITED);
            assert!(HAS_MOVED.load(Relaxed), "it has moved in its look")
        },
        program: |cx, _| load_code(cx, &code(&[Step::Call([0; 3]); 2])),
        comes_back: |cx, _| {
            let here = cx.cpu();
            LOOKED_ON.store(here.0, Relaxed);
            // Behind the first call its code is there. Before that, the fault for it brings a look too.
            if IS_CALLED.load(Relaxed) && !HAS_MOVED.swap(true, Relaxed) {
                let other = CpuId(1 - here.0);
                assert!(cx.may_run_on([other].into_iter().collect()));
                assert_eq!(cx.cpu(), other, "it has gone to the other one")
            }
            true
        },
        call: |cx| {
            let on = LOOKED_ON.load(Relaxed);
            assert_eq!(
                on,
                cx.cpu().0,
                "its role looked on another CPU than its program ran on"
            );
            if IS_CALLED.swap(true, Relaxed) {
                return cx.end_process(EXITED);
            }
            // It loses its CPU, so somebody looks before it goes on.
            let other = CpuId(1 - cx.cpu().0);
            assert!(cx.may_run_on([other].into_iter().collect()))
        },
        ..PLAIN
    };
    runs("a_look_on_another_cpu_doesnt_count", it)
}

/// A program may be anywhere in its own code when a page is missing, and its thread may lose the CPU until the page is there. So its role
/// hears that, and not that the program has made a call. Behind a call it hears of the call.
#[test]
fn a_fault_that_takes_the_cpu_is_no_call() {
    const EXITED: End = End {
        how: How::Exited,
        code: 0,
    };
    /// Nothing is mapped there.
    const MISSING: u64 = 8;
    static STOPS: AtomicU32 = AtomicU32::new(0);
    static LEFT_AT: Mutex<Vec<LeftAt>> = Mutex::new(Vec::new());
    fn goes_to_the_other_cpu(cx: &mut Cx<'_, Machine>) {
        LEFT_AT.lock().expect("a panic ends the process").clear();
        let other = CpuId(1 - cx.cpu().0);
        assert!(cx.may_run_on([other].into_iter().collect()))
    }
    fn has_left_at() -> Option<LeftAt> {
        let all = LEFT_AT.lock().expect("a panic ends the process");
        all.first().copied()
    }
    let it = Test {
        first: |row| {
            let process = row.launch(0);
            assert_eq!(row.end_of(&process), EXITED)
        },
        program: |cx, _| {
            let steps = [Step::Call([0; 3]), Step::Load(MISSING)];
            load_code(cx, &code(&steps))
        },
        comes_back: |_, left_at| {
            let mut all = LEFT_AT.lock().expect("a panic ends the process");
            all.push(left_at);
            false
        },
        call: |cx| {
            STOPS.fetch_add(1, Relaxed);
            goes_to_the_other_cpu(cx)
        },
        // The program does the same step again when this comes back, so it faults a second time.
        trouble: |cx, _| {
            if STOPS.fetch_add(1, Relaxed) == 1 {
                let left_at = has_left_at();
                assert_eq!(left_at, Some(LeftAt::ACall), "behind a call");
                return goes_to_the_other_cpu(cx);
            }
            let left_at = has_left_at();
            assert_eq!(left_at, Some(LeftAt::AnyPlace), "behind a fault");
            cx.end_process(EXITED)
        },
        ..PLAIN
    };
    runs("a_fault_that_takes_the_cpu_is_no_call", it)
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

/// One CPU, and two programs. Each lets go of something that ends in parts, and in its first call it keeps that until the other one has let go
/// too. So both have a rest at once, whoever gets the CPU how often. Each finishes its own: before its call goes back, also if the program has ended in that call, and before
/// its last thread leaves for good.
#[test]
fn each_finishes_what_it_has_let_go() {
    const PARTS: u32 = 3;
    const EXITED: End = End {
        how: How::Exited,
        code: 0,
    };
    /// What each program has still to finish. The program's number is its place.
    static PARTS_LEFT: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
    static CALLS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
    static LOADED: AtomicU32 = AtomicU32::new(0);
    /// So many programs have let go of something in their first call.
    static LET_GO: AtomicU32 = AtomicU32::new(0);
    /// So often a program found the other one with a rest.
    static MET: AtomicU32 = AtomicU32::new(0);
    #[repr(C)]
    struct Parts {
        errand: Errand,
        /// Bare: the address of its thread's word, only to compare it.
        of: usize,
        left: &'static AtomicU32,
    }
    fn me() -> usize {
        Machine::with_me(|me| (&raw const *me.word()).addr()).expect("a thread runs here")
    }
    fn does_one(errand: NonNull<Errand>, _: &mut At<'_, Drain>) {
        // SAFETY: `lets_go` made it, and only its thread has it.
        let parts = unsafe { errand.cast::<Parts>().as_ref() };
        assert_eq!(parts.of, me(), "somebody else finishes it");
        if parts.left.fetch_sub(1, Relaxed) > 1 {
            // SAFETY: it's on no list now, and it's there for good.
            unsafe { Machine::drain_list(|list| list.push_rest(errand)) }
        }
    }
    fn lets_go(who: usize) {
        let left = &PARTS_LEFT[who];
        left.store(PARTS, Relaxed);
        let parts: &'static Parts = Box::leak(Box::new(Parts {
            errand: Errand {
                next: Cell::new(None),
                run: does_one,
            },
            of: me(),
            left,
        }));
        // SAFETY: it's new, and it's there for good.
        unsafe { Machine::drain_list(|list| list.push_rest(NonNull::from(parts).cast())) }
    }
    /// Which program runs. Bare: a place in the lists above.
    fn who() -> usize {
        static FIRST: AtomicUsize = AtomicUsize::new(0);
        let me = me();
        let first = FIRST.compare_exchange(0, me, Relaxed, Relaxed);
        usize::from(first.is_err_and(|first| first != me))
    }
    let it = Test {
        first: |row| {
            let both = [row.launch(0), row.launch(1)];
            for process in both {
                assert_eq!(row.end_of(&process), EXITED)
            }
            let left = PARTS_LEFT.each_ref().map(|left| left.load(Relaxed));
            assert_eq!(left, [0; 2], "nobody has finished it");
            assert!(MET.load(Relaxed) > 0, "never two at once")
        },
        program: |cx, _| {
            load_code(cx, &code(&[Step::Call([0; 3]); 2]))?;
            // Both are there before the first of them makes a call.
            LOADED.fetch_add(1, Relaxed);
            while LOADED.load(Relaxed) < 2 {
                cx.give_way()
            }
            Ok(())
        },
        call: |cx| {
            let who = who();
            let left = PARTS_LEFT[who].load(Relaxed);
            assert_eq!(
                left, 0,
                "a call has gone back, and its thread has something to finish"
            );
            lets_go(who);
            if CALLS[who].load(Relaxed) == 0 {
                // The second one goes on at once, and the first one still has all of it.
                LET_GO.fetch_add(1, Relaxed);
                while LET_GO.load(Relaxed) < 2 {
                    cx.give_way()
                }
            } else {
                cx.give_way()
            }
            if PARTS_LEFT[1 - who].load(Relaxed) > 0 {
                MET.fetch_add(1, Relaxed);
            }
            if CALLS[who].fetch_add(1, Relaxed) == 1 {
                cx.end_process(EXITED)
            }
        },
        ending: |_| {
            let who = who();
            let left = PARTS_LEFT[who].load(Relaxed);
            assert_eq!(
                left, 0,
                "it has left its program, and has something to finish"
            );
            lets_go(who)
        },
        cpus: 1,
        ..PLAIN
    };
    runs("each_finishes_what_it_has_let_go", it)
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
    static HERE: Barrier = Barrier::new();
    /// Waits for the other thread without sleeping. Neither has a timer on this CPU's clock here: before the first round
    /// none has one yet, and after `sleep_until` each CPU has already ticked its own clock before taking a thread from the
    /// queue.
    ///
    /// Sleeping on a short timer here (as [`meet`] does) would let a CPU wake from its alarm while nobody is looking, and
    /// under `WorksBeforeItAsks` claim its thread while the run queue still counts that CPU asleep; if the other CPU then
    /// sleeps before the woken thread is queued, the idle check notices that thread first instead of `IDLE` (#5079).
    fn both_here() {
        let met = HERE.come(2, || {
            thread::yield_now();
            true
        });
        assert!(met, "both threads meet")
    }
    fn sleep_together(at: &mut At<'_, Top>, me: &Current<'_, Machine>, sets_the_time: bool) {
        both_here();
        if sets_the_time {
            WAKES.store(FakeCpu::now().0 + AN_HOUR, Relaxed)
        }
        both_here();
        // A slice that is over may have left its alarm set here (#5236). It rings within a slice, and could wake this CPU while the
        // other one looks and waits for it to sleep. That CPU would then wait for the check, and the check for that CPU.
        while FakeCpu::has_an_alarm() {
            thread::yield_now()
        }
        GOING.fetch_or(1 << FakeCpu::cpu().id.0, Relaxed);
        sleep_until(at, me, WAKES.load(Relaxed));
        assert!(!LOOKING.load(Acquire), "{STAYS}")
    }
    let it = Test {
        first: |row| {
            let other = row.launch(0);
            (0..ROUNDS).for_each(|_| sleep_together(row.at, row.me, true));
            both_here();
            row.end_of(&other);
            assert_eq!(MET.load(Relaxed), ROUNDS, "how often they met")
        },
        program: |cx, _| {
            (0..ROUNDS).for_each(|_| sleep_together(&mut cx.at, &cx.me, false));
            both_here();
            Err(StartError::BadProgram)
        },
        audit: || {
            if GOING.load(Relaxed) != BOTH {
                return;
            }
            GOING.store(0, Relaxed);
            LOOKING.store(true, Release);
            let other = CpuId(1 - FakeCpu::cpu().id.0);
            while !FakeCpu::sleeps(other) {
                thread::yield_now()
            }
            FakeCpu::skip_to(Ticks(WAKES.load(Relaxed)));
            while FakeCpu::sleeps(other) {
                thread::yield_now()
            }
            let ends = FakeCpu::now().0 + STAYS_FOR;
            while FakeCpu::now().0 < ends {
                thread::yield_now()
            }
            MET.fetch_add(1, Relaxed);
            LOOKING.store(false, Release)
        },
        runs_clock: true,
        ..PLAIN
    };
    runs("a_cpu_that_wakes_waits_for_the_one_that_looks", it)
}
const STAYS: &str = "a CPU has left, and another one looks at everything";

/// What these tests keep under a lock.
struct Something;
impl Law for Something {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl State for Something {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "something that nobody waits for";
    fn ready(&self, _: &(), _: &()) -> bool {
        false
    }
    fn take(&mut self, _: &(), _: &()) {}
}
/// It has a lock of its own.
static OBJECT: LazyLock<Gate<Something, ObjectL, Machine>> = LazyLock::new(|| Gate::new(Something));
/// Under the kernel's one lock.
static KERNELS: LazyLock<Gate<Something, ContainerL, Machine>> =
    LazyLock::new(|| Gate::new(Something));

/// While one CPU looks at everything, no other one may change an object. An object has a lock of its own, so that lock has to ask too.
///
/// The one that looks waits here until the other one sleeps. So nothing may wake that one meanwhile: it would wait for the check, and the
/// check for it (#5465). Two things could:
///
/// - **An alarm.** The clock stands still, so none rings, and both CPUs sleep for good.
/// - **The wake at boot.** CPU 0 sends it once the first thread is there, and it may come late, when the other CPU has run that thread
///   already. So the thread ends only when the other CPU sleeps and has taken that wake away.
#[test]
fn whoever_takes_an_objects_lock_asks_for_a_check() {
    let it = Test {
        first: |_| {
            let other = CpuId(1 - FakeCpu::cpu().id.0);
            while !FakeCpu::sleeps_on(other) {
                thread::yield_now()
            }
        },
        audit: || {
            let other = CpuId(1 - FakeCpu::cpu().id.0);
            while !FakeCpu::sleeps(other) {
                thread::yield_now()
            }
            FakeCpu::as_if_on(other, || {
                // SAFETY: that CPU sleeps, so nothing is held there.
                #[expect(clippy::disallowed_methods, reason = "as if on that one's stack")]
                let at = &mut unsafe { At::enter() };
                OBJECT.with(at, |_, _| panic!("{STAYS}, and changes an object"))
            })
        },
        ..PLAIN
    };
    stops(
        "whoever_takes_an_objects_lock_asks_for_a_check",
        "IDLE: a CPU goes on while another one looks at everything",
        || boots(it),
    )
}
/// Takes so many steps through some list.
fn steps(how_many: u32) {
    (0..how_many).for_each(|_| Machine::step())
}
const TOO_LONG: &str = "LOCK: too many steps in one hold";
#[test]
fn an_objects_hold_counts_its_steps() {
    let it = Test {
        first: |row| {
            OBJECT.with(row.at, |_, _| steps(STEPS_IN_ONE_HOLD));
            OBJECT.with(row.at, |_, _| steps(STEPS_IN_ONE_HOLD + 1));
            panic!("nobody has counted them")
        },
        ..PLAIN
    };
    stops("an_objects_hold_counts_its_steps", TOO_LONG, || boots(it))
}
/// Whoever looks at those who wait at a gate has its lock all the while. So that counts too.
#[test]
fn a_look_counts_as_steps() {
    let it = Test {
        first: |row| {
            let looks = STEPS_IN_ONE_HOLD / STEPS_OF_A_LOOK;
            let looks = || (0..looks).for_each(|_| <Machine as Platform>::looks_at_one());
            OBJECT.with(row.at, |_, _| looks());
            OBJECT.with(row.at, |_, _| {
                looks();
                Machine::step()
            });
            panic!("nobody has counted them")
        },
        ..PLAIN
    };
    stops("a_look_counts_as_steps", TOO_LONG, || boots(it))
}
/// Whoever waits for the kernel's lock waits for all that its holder does meanwhile, also with an object.
#[test]
fn a_hold_counts_what_is_done_with_an_object() {
    let it = Test {
        first: |row| {
            // Each hold begins at 0.
            for _ in 0..2 {
                KERNELS.with(row.at, |_, at| {
                    steps(STEPS_IN_ONE_HOLD / 2);
                    OBJECT.with(at, |_, _| steps(STEPS_IN_ONE_HOLD / 2))
                })
            }
            KERNELS.with(row.at, |_, at| {
                steps(STEPS_IN_ONE_HOLD / 2);
                OBJECT.with(at, |_, _| steps(STEPS_IN_ONE_HOLD / 2 + 1))
            });
            panic!("nobody has counted them")
        },
        ..PLAIN
    };
    let name = "a_hold_counts_what_is_done_with_an_object";
    stops(name, TOO_LONG, || boots(it))
}
/// A CPU says that a page is on its way only after the last count on it has gone. Nothing may make that moment long, such as whatever
/// somebody does with an object. Under the kernel's lock, nobody who wants memory could look anyway.
#[test]
fn no_page_ends_while_an_object_is_locked() {
    let it = Test {
        first: |row| {
            let page = Machine::memory().frames.take(row.at).expect("room");
            KERNELS.with(row.at, |_, _| drop(page));
            let page = Machine::memory().frames.take(row.at).expect("room");
            OBJECT.with(row.at, |_, _| drop(page));
            panic!("the page went, and nobody has said a word")
        },
        ..PLAIN
    };
    stops(
        "no_page_ends_while_an_object_is_locked",
        "PAGE: its last count goes while an object is locked",
        || boots(it),
    )
}
/// How often this CPU has noted who has the kernel's lock.
fn has_noted_who(cpu: CpuId) -> usize {
    let nth = usize::try_from(cpu.0).expect("a small number");
    let its_ring = each_cpus::<TraceRing>(|record| record.trace).nth(nth);
    let entries = its_ring.expect("it's there").entries.iter();
    let is_one = |entry: &&Entry| entry.event.load(Acquire) == Event::WaitsForLock as u32;
    entries.filter(is_one).count()
}
/// One CPU has the kernel's lock and is through with an object, and another one waits for the kernel's lock. That one notes who has it.
/// Nobody waits for the object.
#[test]
fn an_objects_lock_isnt_the_kernels() {
    static WANTS_IT: AtomicBool = AtomicBool::new(false);
    static IS_HELD: AtomicBool = AtomicBool::new(false);
    let it = Test {
        first: |row| {
            let other = row.launch(0);
            while !WANTS_IT.load(Acquire) {
                thread::yield_now()
            }
            let waiter = CpuId(1 - FakeCpu::cpu().id.0);
            let before = has_noted_who(waiter);
            KERNELS.with(row.at, |_, at| {
                OBJECT.with(at, |_, _| ());
                IS_HELD.store(true, Release);
                while !KERNELS.others_want_it(at) {
                    spin_loop()
                }
                // It has looked many times before it stands in line, and it notes that only once.
                let noted = has_noted_who(waiter) - before;
                assert_eq!(noted, 1, "how often it has noted who has the lock");
                OBJECT.with(at, |_, at| {
                    let wanted = OBJECT.others_want_it(at);
                    assert!(!wanted, "a CPU waits for another lock, and not here")
                })
            });
            row.end_of(&other);
        },
        program: |cx, _| {
            // The other thread doesn't give up its CPU, and neither does this one. So each has one of the two.
            WANTS_IT.store(true, Release);
            while !IS_HELD.load(Acquire) {
                thread::yield_now()
            }
            KERNELS.with(&mut cx.at, |_, _| ());
            Err(StartError::BadProgram)
        },
        ..PLAIN
    };
    runs("an_objects_lock_isnt_the_kernels", it)
}
/// A thread has let go of the kernel's lock. Then a CPU without a thread has it, and the first one waits. What a CPU does between two
/// threads belongs to nobody, so there is nobody to note. Whoever had it before isn't at it any more.
///
/// The other CPU sleeps for good, as in [`whoever_takes_an_objects_lock_asks_for_a_check`], and a host thread takes the lock for it.
#[test]
fn whoever_has_let_go_of_the_lock_hasnt_got_it() {
    static IS_HELD: AtomicBool = AtomicBool::new(false);
    fn has_it(other: CpuId) {
        FakeCpu::as_if_on(other, || {
            // SAFETY: that CPU sleeps, so nothing is held there.
            #[expect(clippy::disallowed_methods, reason = "as if on that one's stack")]
            let at = &mut unsafe { At::enter() };
            KERNELS.with(at, |_, at| {
                IS_HELD.store(true, Release);
                // Whoever stands in line has looked many times before.
                while !KERNELS.others_want_it(at) {
                    spin_loop()
                }
            })
        })
    }
    let it = Test {
        first: |row| {
            let me = FakeCpu::cpu().id;
            let other = CpuId(1 - me.0);
            while !FakeCpu::sleeps_on(other) {
                thread::yield_now()
            }
            KERNELS.with(row.at, |_, _| ());
            let before = has_noted_who(me);
            thread::scope(|s| {
                s.spawn(|| has_it(other));
                while !IS_HELD.load(Acquire) {
                    thread::yield_now()
                }
                KERNELS.with(row.at, |_, _| ())
            });
            let noted = has_noted_who(me) - before;
            assert_eq!(noted, 0, "it has noted somebody who has let go");
        },
        ..PLAIN
    };
    runs("whoever_has_let_go_of_the_lock_hasnt_got_it", it)
}

/// First, one CPU sleeps on an alarm an hour ahead while the other sleeps with none, so the last CPU to sleep has to
/// check the other's clock (`OnlyItsOwnClockCounts`), and `audit` skips the clock to wake it. Then, one CPU's alarm
/// rings, and just then the other one goes to sleep, as the last. The first has woken, but hasn't said so. It may have
/// seen that nobody looks at anything yet. So it has to look again when it says so.
///
/// **This proves the second rule only with the planted mistake,** which waits between the two looks until a check has
/// begun. Nothing holds a CPU up there otherwise. If somebody really takes the second look away, that goes unnoticed
/// about every other time. And how often a check begins just as a CPU wakes is up to the host, so this only prints it.
///
/// Not for Miri: there they never met in the few rounds that it has time for.
#[test]
fn a_cpu_wakes_just_as_the_last_one_goes_to_sleep() {
    /// Half of them are for a CPU that takes long to say so.
    const ROUNDS: u32 = 200;
    const AN_HOUR: u64 = 3_600 * FakeCpu::HZ;
    const SOON: u64 = FakeCpu::HZ / 10_000;
    static MET: AtomicU32 = AtomicU32::new(0);
    /// Which CPU the program sleeps on, and until when.
    static SLEEPS_ON: AtomicU32 = AtomicU32::new(0);
    static WAKES: AtomicU64 = AtomicU64::new(0);
    /// The program is on its way to sleep until an hour ahead while the first thread sleeps with no alarm.
    static WAITING_ALONE: AtomicBool = AtomicBool::new(false);
    static LOOKING: AtomicBool = AtomicBool::new(false);
    fn has_woken() -> bool {
        FakeCpu::now().0 >= WAKES.load(Relaxed) && !FakeCpu::sleeps(CpuId(SLEEPS_ON.load(Relaxed)))
    }
    let it = Test {
        first: |row| {
            let other = row.launch(0);
            // Make the other CPU sleep first with an alarm an hour ahead, then sleep last with no alarm.
            meet(row.at, row.me);
            while !WAITING_ALONE.load(Acquire) {
                thread::yield_now()
            }
            let sleeps_on = CpuId(SLEEPS_ON.load(Relaxed));
            while !FakeCpu::sleeps(sleeps_on) {
                thread::yield_now()
            }
            let got = token().wait(row.at, row.me, 1, Until::default());
            got.expect("nobody kills it");
            assert!(
                !WAITING_ALONE.load(Acquire),
                "the check didn't run while the other CPU held the alarm"
            );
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
            meet(&mut cx.at, &cx.me);
            SLEEPS_ON.store(FakeCpu::cpu().id.0, Relaxed);
            WAKES.store(FakeCpu::now().0 + AN_HOUR, Relaxed);
            WAITING_ALONE.store(true, Release);
            sleep_until(&mut cx.at, &cx.me, WAKES.load(Relaxed));
            let got = token().wait(&mut cx.at, &cx.me, 0, Until::default());
            got.expect("nobody kills it");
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
            if WAITING_ALONE.swap(false, AcqRel) {
                FakeCpu::skip_to(Ticks(WAKES.load(Relaxed)));
            } else if has_woken() {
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
        runs_clock: true,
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
            old.release(&mut cx.at, &cx.me);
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

/// Another program is ready the whole time. Whoever waits for memory loses its CPU, and may have a turn that others wait for. So it goes on
/// before that program, which may compute for ever. But that's for this one wait: when it gives way, it's the other one's turn.
///
/// What a thread has let go itself comes back before it leaves its CPU. So `GIVES` keeps a second CPU, and has the only frame that is on its
/// way. All others are on the other CPU, in the order of their numbers, and each step waits for the one before.
///
/// `GIVES` may come back from the meeting on the other CPU, and a CPU's pocket may have pages. If `WANTS` found those missing, it would sleep
/// too early, and nobody answers for a CPU whose thread waits for a step. So `GIVES` fills its pocket and empties it again once it keeps its
/// CPU, and the others begin after that.
#[test]
fn whoever_waited_for_memory_goes_on_first() {
    const GIVES: u8 = 0;
    const WANTS: u8 = 1;
    const HOLDS_THE_CPU: u8 = 2;
    const WAKER: u8 = 3;
    const COMPUTES: u8 = 4;
    const KEEPS_NOTHING: u32 = 1;
    const HAS_A_GIFT: u32 = 2;
    const IS_ON_ITS_WAY: u32 = 3;
    const SLEEPS: u32 = 4;
    const IS_BACK: u32 = 5;
    const OVER: u32 = 6;
    static STEP: AtomicU32 = AtomicU32::new(0);
    static GIFT: Mutex<Option<Counted<Machine>>> = Mutex::new(None);
    static RAN: AtomicBool = AtomicBool::new(false);
    fn waits_for(step: u32) {
        while STEP.load(Acquire) < step {
            thread::yield_now()
        }
    }
    let it = Test {
        first: |row| {
            let gives = row.launch(GIVES);
            meet(row.at, row.me);
            waits_for(KEEPS_NOTHING);
            let all = [WANTS, HOLDS_THE_CPU, WAKER, COMPUTES].map(|who| row.launch(who));
            all.iter()
                .chain([&gives])
                .for_each(|one| _ = row.end_of(one))
        },
        program: |cx, who| {
            let frames = &Machine::memory().frames;
            match who {
                GIVES => {
                    meet(&mut cx.at, &cx.me);
                    drop(frames.take(&mut cx.at));
                    let had_some = frames.empty_pocket(&mut cx.at.lend());
                    assert!(had_some, "its CPU has a pocket by now");
                    STEP.store(KEEPS_NOTHING, Release);
                    waits_for(HAS_A_GIFT);
                    drop(GIFT.lock().unwrap().take());
                    STEP.store(IS_ON_ITS_WAY, Release);
                    waits_for(SLEEPS);
                    Machine::drains(&mut cx.at.lend());
                    frames.empty_pocket(&mut cx.at.lend());
                    STEP.store(IS_BACK, Release);
                    waits_for(OVER)
                }
                HOLDS_THE_CPU => {
                    STEP.store(SLEEPS, Release);
                    waits_for(IS_BACK)
                }
                WAKER => admit_go().with(&mut cx.at, |go, _| go.0 = true),
                COMPUTES => RAN.store(true, Relaxed),
                _ => {
                    let mut all: Vec<_> = iter::from_fn(|| frames.take(&mut cx.at).ok()).collect();
                    assert!(!RAN.load(Relaxed), "the other program came first");
                    drop(all.pop());
                    let frame = frames.take(&mut cx.at);
                    assert!(frame.is_ok(), "no memory, and some was on its own list");
                    *GIFT.lock().unwrap() = frame.ok();
                    STEP.store(HAS_A_GIFT, Release);
                    waits_for(IS_ON_ITS_WAY);
                    let frame = frames.take(&mut cx.at);
                    assert!(frame.is_ok(), "no memory, and some was on its way");
                    assert_eq!(STEP.load(Acquire), IS_BACK, "it has never slept");
                    let ran = RAN.load(Relaxed);
                    assert!(!ran, "a program ran before whoever had its memory");
                    drop((frame, all));
                    // WAKER is next, and wakes us while COMPUTES is ready.
                    let _ = admit_go().wait(&mut cx.at, &cx.me, (), Until::default());
                    let ran = RAN.load(Relaxed);
                    STEP.store(OVER, Release);
                    assert!(ran, "it gives way, and no other program runs")
                }
            }
            Err(StartError::BadProgram)
        },
        ..PLAIN
    };
    runs("whoever_waited_for_memory_goes_on_first", it)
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

/// A personality for hosted launch tests: its `ProcessRole` keeps `stdio` open until `ProcessRole::ending`, as Linux's and
/// the toy's do, and its payload byte selects whether `admit` fails, `load` fails, `load` blocks for a kill, or a program runs.
const PROBE: PersonalityName = PersonalityName::of(b"probe");
const NOBODY: PersonalityName = PersonalityName::of(b"nobody");
const ADMIT_FAILS: u8 = 0;
const LOAD_FAILS: u8 = 1;
const LOAD_BLOCKS: u8 = 2;
const LOAD_OOM: u8 = 3;
const RUN_AND_EXIT: u8 = 4;
const HOARD_FRAMES: u8 = 5;
const ADMIT_AFTER_OPEN: u8 = 6;
const WAKE_ADMIT: u8 = 7;
const ADMIT_OOM: u8 = 8;
const RETRY_36: u8 = 9;
const ANSWERS_WITH_A_WRITE: u8 = 10;
const WATCHED_BY_MANY: u8 = 11;

/// Lets `ADMIT_AFTER_OPEN` wait until the host has answered `Open` and released `WAKE_ADMIT`, with zero timers.
struct AdmitGo(bool);
impl State for AdmitGo {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "admit after Open";
    fn ready(&self, _: &(), (): &()) -> bool {
        self.0
    }
    fn take(&mut self, _: &(), (): &()) {
        self.0 = false
    }
}
fn admit_go() -> &'static Gate<AdmitGo, ObjectL, Machine> {
    static GATE: OnceLock<Gate<AdmitGo, ObjectL, Machine>> = OnceLock::new();
    GATE.get_or_init(|| Gate::new(AdmitGo(false)))
}
#[expect(
    clippy::disallowed_methods,
    reason = "a test names one byte of its own buffer for a 0-byte EOF read"
)]
fn one_byte_range() -> UserRange {
    UserRange::new(UserVa::LOWEST.get(), 1).expect("one byte at LOWEST")
}

struct ProbeStreams(
    /// Kept until `ProcessRole::ending`.
    [Option<Ref<Stream<Machine>>>; 3],
);
impl Law for ProbeStreams {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct ProbeRole {
    stdio: Locked<ProbeStreams, ObjectL, Machine>,
    rests: &'static Rests<Machine>,
}
impl Pooled for ProbeRole {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
struct Probe {
    roles: Pool<ProbeRole>,
    rests: &'static Rests<Machine>,
}
impl Named for Probe {
    const NAME: PersonalityName = PROBE;
}
impl Personality<Machine> for Probe {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Machine>,
    ) -> Result<Roles<Machine>, StartError> {
        let kind = what.payload.first().copied().expect("kind byte");
        if kind == ADMIT_FAILS {
            return Err(StartError::BadProgram);
        }
        if kind == ADMIT_OOM {
            let frames = &Machine::memory().frames;
            let mut held = Vec::new();
            loop {
                match frames.take(at) {
                    Ok(frame) => held.push(frame),
                    Err(why) => return Err(why.into()),
                }
            }
        }
        if kind == ADMIT_AFTER_OPEN {
            // Ring the already-queued `Open` requests and sleep until the host has answered them and released `WAKE_ADMIT`.
            drain_here::<Machine>(&mut at.lend());
            let waited = Machine::with_me(|me| admit_go().wait(at, me, (), Until::default()));
            assert!(
                matches!(waited, Some(Ok(()))),
                "control thread waited for Open before admit fails"
            );
            return Err(StartError::BadProgram);
        }
        let role = Ref::new(
            at,
            &self.roles,
            ProbeRole {
                stdio: Locked::new(ProbeStreams(what.stdio.clone())),
                rests: self.rests,
            },
        )?;
        Ok(Roles {
            process: as_dyn!(role.clone(), dyn ProcessRole<Machine>),
            thread: as_dyn!(role, dyn ThreadRole<Machine>),
        })
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        Ok(())
    }
}
impl ProcessRole<Machine> for ProbeRole {
    fn ending(&self, last: &mut LastOut<'_, Machine>, _: End) {
        let old = self.stdio.with(&mut last.at(), |s, _| take(&mut s.0));
        drop(old);
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, _: &mut StallReport) {}
}
impl ThreadRole<Machine> for ProbeRole {
    fn load(&self, cx: &mut Cx<'_, Machine>, payload: &Bytes<Machine>) -> Result<(), StartError> {
        let kind = payload.first().copied().expect("kind byte");
        match kind {
            LOAD_FAILS => Err(StartError::BadProgram),
            LOAD_BLOCKS => {
                let never = Gate::<Never, ObjectL, Machine>::new(Never);
                let _ = never.wait(&mut cx.at, &cx.me, (), Until::default());
                // Even if `load` returns `Ok(())`, `has_loaded` sees the kill and reports `NotStarted(Killed)`.
                Ok(())
            }
            LOAD_OOM => {
                let frames = &Machine::memory().frames;
                let mut held = Vec::new();
                loop {
                    match frames.take(&mut cx.at) {
                        Ok(frame) => held.push(frame),
                        Err(why) => return Err(why.into()),
                    }
                }
            }
            HOARD_FRAMES => {
                // Map our own code/stack BEFORE taking all remaining frames so the exact count released stays free.
                let code = code(&[LEAVE]);
                load_code(cx, &code)?;
                let frames = &Machine::memory().frames;
                let mut held: Vec<Counted<Machine>> =
                    iter::from_fn(|| frames.take(&mut cx.at).ok()).collect();
                // Put back exactly three 16-frame aligned runs (48 frames = enough for 2 stream buffers of 16 frames
                // each + space/load, and enough for RETRY_36 to take 36 frames only if neither 16-frame stream leaked).
                held.sort_by_key(|f| f.frame().0);
                let mut released_runs = 0;
                let mut i = 0;
                while i + 16 <= held.len() && released_runs < 3 {
                    let base = held[i].frame().0;
                    if base.is_multiple_of(16) && held[i + 15].frame().0 == base + 15 {
                        drop(held.drain(i..i + 16));
                        released_runs += 1;
                    } else {
                        i += 1;
                    }
                }
                assert_eq!(released_runs, 3, "expected 3 contiguous 16-frame runs");
                let never = Gate::<Never, ObjectL, Machine>::new(Never);
                let _ = never.wait(&mut cx.at, &cx.me, (), Until::default());
                drop(held);
                Ok(())
            }
            RETRY_36 => {
                let frames = &Machine::memory().frames;
                let mut need = Vec::with_capacity(36);
                for _ in 0..36 {
                    need.push(frames.take(&mut cx.at)?);
                }
                drop(need);
                let code = code(&[LEAVE]);
                load_code(cx, &code)
            }
            RUN_AND_EXIT => {
                let code = code(&[LEAVE]);
                load_code(cx, &code)
            }
            WAKE_ADMIT => {
                let stdin = self.stdio.with(&mut cx.at, |all, _| all.0[0].clone());
                let stdin = stdin.expect("waker stdin");
                let mut to = Transfer::new(&cx.space, one_byte_range());
                let n = stdin
                    .read(&mut cx.at, &cx.me, &mut to, Until::default())
                    .expect("waker read gets EOF");
                assert_eq!(n, 0, "host sends EOF to wake admit");
                admit_go().with(&mut cx.at, |go, _| go.0 = true);
                let code = code(&[LEAVE]);
                load_code(cx, &code)
            }
            ANSWERS_WITH_A_WRITE => {
                let both = self.stdio.with(&mut cx.at, |all, _| all.0.clone());
                let stream = |n: usize| both[n].as_ref().expect("it has both");
                let mut to = Transfer::new(&cx.space, one_byte_range());
                let read = stream(0).read(&mut cx.at, &cx.me, &mut to, Until::default());
                assert_eq!(read.expect("nobody ends it"), 0, "it only waits here");
                load_code(cx, &code(&[LEAVE]))?;
                let frames = &Machine::memory().frames;
                drop(frames.take(&mut cx.at)?);
                drain_here::<Machine>(&mut cx.at.lend());
                let has_one = !frames.pocket_mask(&mut cx.at).is_empty();
                assert!(has_one, "no pocket, so there's nothing to answer");
                let before = total(Count::Doorbell);
                let mut from = Transfer::new(&cx.space, one_byte_range());
                let wrote = stream(1).write_at_once(&mut cx.at, &cx.me, &mut from);
                assert_eq!(wrote.expect("the host takes it"), Some(1), "there is room");
                assert_eq!(total(Count::Doorbell), before, "the list hasn't run yet");
                assert!(frames.empty_pocket(&mut cx.at.lend()), "it has a pocket");
                assert_eq!(total(Count::Doorbell), before + 1, "bells of an answer");
                Ok(())
            }
            WATCHED_BY_MANY => {
                shows_it_to_many(cx, self.rests);
                Err(StartError::BadProgram)
            }
            other => panic!("unexpected probe kind {other}"),
        }
    }
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        cx.end_process(End {
            how: How::Exited,
            code: 0,
        })
    }
    fn trouble(&self, _: &mut Cx<'_, Machine>, _: Trouble) {
        unreachable!("probe never faults")
    }
    fn attention(&self, _: &mut Cx<'_, Machine>, _: Alerts) {}
    fn ending(&self, _: &mut Exiting<'_, Machine>) {}
}
fn boot_probe(cpus: u32, ram: u64) -> carrick_ladder::fake_cpu::Host {
    boot_with(cpus, ram, |record, cpu| {
        RECORD.get_or_init(|| record);
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let probe = Probe {
                roles: Pool::new::<Machine>(),
                rests: kinds.rests(),
            };
            kinds.add(at, probe)
        })
    })
}

/// A CPU gives its pocket back, and with that its list runs to the end. Something there has a request for the host. The CPU may sleep right after
/// that, so the host has to hear of it now.
#[test]
fn an_answer_rings_for_what_it_starts() {
    alone("an_answer_rings_for_what_it_starts", || {
        let mut host = boot_probe(1, 16 << 20);
        launch_as(&mut host, PROBE, 1, [1, 2, 0], &[ANSWERS_WITH_A_WRITE]);
        let mut sent = 0;
        while let Some(asked) = host.next_request() {
            let answer = match asked.request {
                Request::Send { .. } => {
                    sent += 1;
                    Reply { count: 1, ..DONE }
                }
                Request::Open { .. }
                | Request::Close { .. }
                | Request::Recv { .. }
                | Request::NextCommand { .. }
                | Request::Report { .. } => DONE,
            };
            host.answer(asked, answer)
        }
        assert_eq!(sent, 1, "writes that the host has heard of");
        stop(host)
    })
}

/// Every way a launch can end before its program runs must close its streams and have those closes answered before
/// reporting `NotStarted`: for input, for output, and for both, on 1 CPU and on 2 (#5043).
fn failed_launch_closes_its_streams(name: &str, cpus: u32) {
    alone(name, || {
        let mut host = boot_probe(cpus, 16 << 20);
        let mut next_job = 1u32;

        // 1. load fails (both Open answered promptly and Open held until the machine settles), admit fails, NoPersonality.
        for stdio in [[1, 0, 0], [0, 1, 0], [1, 2, 3]] {
            let expected_streams = stdio.iter().filter(|&&o| o != 0).count();
            for (case, who, kind, why, hold_open) in [
                (
                    "load_fails_open_first",
                    PROBE,
                    LOAD_FAILS,
                    StartError::BadProgram,
                    false,
                ),
                (
                    "load_fails_open_held",
                    PROBE,
                    LOAD_FAILS,
                    StartError::BadProgram,
                    true,
                ),
                (
                    "admit_fails",
                    PROBE,
                    ADMIT_FAILS,
                    StartError::BadProgram,
                    false,
                ),
                (
                    "no_personality",
                    NOBODY,
                    LOAD_FAILS,
                    StartError::NoPersonality,
                    false,
                ),
            ] {
                let job = next_job;
                next_job += 1;
                launch_as(&mut host, who, job, stdio, &[kind]);

                let mut opens: Vec<Asked> = Vec::new();
                let mut closes: Vec<Asked> = Vec::new();
                while let Some(asked) = host.next_request() {
                    match asked.request {
                        Request::Open { .. } => {
                            if hold_open {
                                opens.push(asked);
                            } else {
                                host.answer(asked, DONE);
                            }
                        }
                        Request::Close { .. } => closes.push(asked),
                        Request::Report { job: j, news } => {
                            panic!(
                                "cpus={cpus} {case} stdio={stdio:?}: Report({j:?}, {news:?}) arrived before Close was answered (opens_held={}, closes_held={})",
                                opens.len(),
                                closes.len()
                            );
                        }
                        other @ (Request::Recv { .. }
                        | Request::Send { .. }
                        | Request::NextCommand { .. }) => {
                            panic!("unexpected request: {other:?}")
                        }
                    }
                }
                if hold_open {
                    assert_eq!(
                        opens.len(),
                        expected_streams,
                        "cpus={cpus} {case}: held opens"
                    );
                    for open in opens.drain(..) {
                        host.answer(open, DONE);
                    }
                    while let Some(asked) = host.next_request() {
                        match asked.request {
                            Request::Close { .. } => closes.push(asked),
                            Request::Report { job: j, news } => {
                                panic!(
                                    "cpus={cpus} {case} stdio={stdio:?}: Report({j:?}, {news:?}) arrived before Close was answered (closes_held={})",
                                    closes.len()
                                );
                            }
                            other @ (Request::Open { .. }
                            | Request::Recv { .. }
                            | Request::Send { .. }
                            | Request::NextCommand { .. }) => {
                                panic!("unexpected request after Open: {other:?}")
                            }
                        }
                    }
                }
                assert_eq!(
                    closes.len(),
                    expected_streams,
                    "cpus={cpus} {case} stdio={stdio:?}: every stream closes before Report"
                );
                for close in closes.drain(..) {
                    host.answer(close, DONE);
                }
                let mut reports = Vec::new();
                while let Some(asked) = host.next_request() {
                    match asked.request {
                        Request::Report { job: j, news } => {
                            reports.push((j, news));
                            host.answer(asked, DONE);
                        }
                        other @ (Request::Open { .. }
                        | Request::Close { .. }
                        | Request::Recv { .. }
                        | Request::Send { .. }
                        | Request::NextCommand { .. }) => {
                            panic!("unexpected request after Close: {other:?}")
                        }
                    }
                }
                assert_eq!(
                    reports,
                    [(JobId(job), News::NotStarted(why))],
                    "cpus={cpus} {case} stdio={stdio:?}"
                );
            }

            // 1b. `admit` fails AFTER the host has already answered `Open` (forces undrained `stdio` drop to meet an
            // already-open stream in `Job::follow`, on both 1 CPU and 2 CPUs without pinning a CPU).
            let waker_job = next_job;
            let fail_job = next_job + 1;
            next_job += 2;
            const WAKER_OFFER: u32 = 99;
            launch_as(
                &mut host,
                PROBE,
                waker_job,
                [WAKER_OFFER, 0, 0],
                &[WAKE_ADMIT],
            );
            let mut waker_stream = None;
            let mut held_recv = None;
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Open { stream, offer } if offer == Offer(WAKER_OFFER) => {
                        waker_stream = Some(stream);
                        host.answer(asked, DONE);
                    }
                    Request::Recv { stream, .. } if Some(stream) == waker_stream => {
                        held_recv = Some(asked);
                    }
                    other @ (Request::Open { .. }
                    | Request::Close { .. }
                    | Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }
                    | Request::Report { .. }) => {
                        panic!("cpus={cpus} admit_after_open waker setup: {other:?}")
                    }
                }
            }
            let waker_stream = waker_stream.expect("waker stream opened");
            let held_recv = held_recv.expect("waker waiting on Recv");

            launch_as(&mut host, PROBE, fail_job, stdio, &[ADMIT_AFTER_OPEN]);
            let mut opens = 0usize;
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Open { .. } => {
                        opens += 1;
                        host.answer(asked, DONE);
                    }
                    other @ (Request::Close { .. }
                    | Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }
                    | Request::Report { .. }) => {
                        panic!("cpus={cpus} admit_after_open: unexpected before wake: {other:?}")
                    }
                }
            }
            assert_eq!(
                opens, expected_streams,
                "cpus={cpus} admit_after_open opens"
            );
            // Every `Open` reply has now been drained on its CPU. Send EOF to the waker so `admit` returns `BadProgram`.
            host.answer(held_recv, DONE);
            let mut closes = Vec::new();
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Close { stream, .. } if stream == waker_stream => {
                        host.answer(asked, DONE);
                    }
                    Request::Close { .. } => closes.push(asked),
                    Request::Report { job, news } if job == JobId(waker_job) => {
                        assert!(matches!(news, News::Loaded | EXITED));
                        host.answer(asked, DONE);
                    }
                    Request::Report { job: j, news } => {
                        panic!(
                            "cpus={cpus} admit_after_open stdio={stdio:?}: Report({j:?}, {news:?}) arrived before Close was answered (closes_held={})",
                            closes.len()
                        );
                    }
                    other @ (Request::Open { .. }
                    | Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }) => {
                        panic!("cpus={cpus} admit_after_open: unexpected after wake: {other:?}")
                    }
                }
            }
            assert_eq!(
                closes.len(),
                expected_streams,
                "cpus={cpus} admit_after_open stdio={stdio:?}: every stream closes before Report"
            );
            for close in closes {
                host.answer(close, DONE);
            }
            let mut reports = Vec::new();
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Close { stream, .. } if stream == waker_stream => {
                        host.answer(asked, DONE);
                    }
                    Request::Report { job, news } if job == JobId(waker_job) => {
                        assert!(matches!(news, News::Loaded | EXITED));
                        host.answer(asked, DONE);
                    }
                    Request::Report { job: j, news } if j == JobId(fail_job) => {
                        reports.push((j, news));
                        host.answer(asked, DONE);
                    }
                    other @ (Request::Open { .. }
                    | Request::Close { .. }
                    | Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }
                    | Request::Report { .. }) => {
                        panic!("cpus={cpus} admit_after_open: unexpected after Close: {other:?}")
                    }
                }
            }
            assert_eq!(
                reports,
                [(JobId(fail_job), News::NotStarted(StartError::BadProgram))]
            );

            // 2. Killed while load is blocked.
            let job = next_job;
            next_job += 1;
            launch_as(&mut host, PROBE, job, stdio, &[LOAD_BLOCKS]);
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Open { .. } => host.answer(asked, DONE),
                    other @ (Request::Close { .. }
                    | Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }
                    | Request::Report { .. }) => {
                        panic!("unexpected while load blocks: {other:?}")
                    }
                }
            }
            kill(&mut host, job);
            let mut closes = Vec::new();
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Close { .. } => closes.push(asked),
                    Request::Report { job: j, news } => {
                        panic!(
                            "cpus={cpus} load_killed stdio={stdio:?}: Report({j:?}, {news:?}) arrived before Close was answered"
                        );
                    }
                    other @ (Request::Open { .. }
                    | Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }) => {
                        panic!("unexpected after kill: {other:?}")
                    }
                }
            }
            assert_eq!(
                closes.len(),
                expected_streams,
                "cpus={cpus} load_killed closes"
            );
            for close in closes {
                host.answer(close, DONE);
            }
            let mut reports = Vec::new();
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Report { job: j, news } => {
                        reports.push((j, news));
                        host.answer(asked, DONE);
                    }
                    other @ (Request::Open { .. }
                    | Request::Close { .. }
                    | Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }) => {
                        panic!("unexpected after kill Close: {other:?}")
                    }
                }
            }
            assert_eq!(
                reports,
                [(JobId(job), News::NotStarted(StartError::Killed))]
            );

            // 3. Host refuses Open while load fails: no Close is sent, and NotStarted arrives cleanly.
            let job = next_job;
            next_job += 1;
            launch_as(&mut host, PROBE, job, stdio, &[LOAD_FAILS]);
            let mut reports = Vec::new();
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Open { .. } => host.answer(asked, refused(HostError::Closed)),
                    Request::Close { .. } => panic!("Close sent for a refused Open"),
                    Request::Report { job: j, news } => {
                        reports.push((j, news));
                        host.answer(asked, DONE);
                    }
                    other @ (Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }) => {
                        panic!("unexpected on refused Open: {other:?}")
                    }
                }
            }
            assert_eq!(
                reports,
                [(JobId(job), News::NotStarted(StartError::BadProgram))]
            );
        }

        stop(host);
    })
}
#[test]
fn a_failed_launch_closes_its_streams_before_reporting_on_one_cpu() {
    failed_launch_closes_its_streams(
        "a_failed_launch_closes_its_streams_before_reporting_on_one_cpu",
        1,
    )
}
#[test]
fn a_failed_launch_closes_its_streams_before_reporting_on_two_cpus() {
    failed_launch_closes_its_streams(
        "a_failed_launch_closes_its_streams_before_reporting_on_two_cpus",
        2,
    )
}

/// An embedder that launches again at once after `NotStarted(NoMemory)` finds the failed launch's stream buffers and
/// loaded pages already free, even before answering the `Report` (#5043).
fn failed_launch_frees_its_memory(name: &str, cpus: u32) {
    alone(name, || {
        let mut host = boot_probe(cpus, 16 << 20);

        // Warm pools with one normal 2-stream job.
        launch_as(&mut host, PROBE, 1, [1, 2, 0], &[RUN_AND_EXIT]);
        let mut warm = Vec::new();
        while let Some(asked) = host.next_request() {
            if let Request::Report { job, news } = asked.request {
                warm.push((job, news));
            }
            host.answer(asked, DONE);
        }
        assert_eq!(warm, [(JobId(1), News::Loaded), (JobId(1), EXITED)]);

        // Hold all frames except three 16-frame runs (48 frames = enough for one 2-stream launch, not two).
        launch_as(&mut host, PROBE, 2, [0, 0, 0], &[HOARD_FRAMES]);
        while let Some(asked) = host.next_request() {
            host.answer(asked, DONE);
        }

        // Once `load` fails with NoMemory (2 streams), and once `admit` fails with NoMemory after opening 2 streams.
        for (fail_job, retry_job, stdio, kind) in
            [(3, 4, [1, 2, 0], LOAD_OOM), (5, 6, [1, 2, 0], ADMIT_OOM)]
        {
            launch_as(&mut host, PROBE, fail_job, stdio, &[kind]);
            let mut held_report = None;
            let mut saw_open = 0usize;
            let mut saw_close = 0usize;
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Open { .. } => {
                        saw_open += 1;
                        host.answer(asked, DONE);
                    }
                    Request::Close { .. } => {
                        saw_close += 1;
                        host.answer(asked, DONE);
                    }
                    Request::Report { job, news } if job == JobId(fail_job) => {
                        assert_eq!(
                            news,
                            News::NotStarted(StartError::NoMemory),
                            "cpus={cpus} job={fail_job}"
                        );
                        assert_eq!(
                            (saw_open, saw_close),
                            (2, 2),
                            "cpus={cpus} job={fail_job}: both opened streams closed before NotStarted"
                        );
                        held_report = Some(asked);
                        break;
                    }
                    other @ (Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }
                    | Request::Report { .. }) => {
                        panic!("unexpected for failing job {fail_job}: {other:?}")
                    }
                }
            }
            let held_report = held_report.expect("NotStarted report arrived");

            // Launch again AT ONCE before even answering the Report: `RETRY_36` needs 36 of the 48 free frames,
            // which only fit if both 16-frame stream buffers and all `load`/`admit` frames are already back.
            launch_as(&mut host, PROBE, retry_job, [0, 0, 0], &[RETRY_36]);
            host.answer(held_report, DONE);
            let mut retry_news = Vec::new();
            while let Some(asked) = host.next_request() {
                if let Request::Report { job, news } = asked.request
                    && job == JobId(retry_job)
                {
                    retry_news.push(news);
                }
                host.answer(asked, DONE);
            }
            assert_eq!(
                retry_news,
                [News::Loaded, EXITED],
                "cpus={cpus} immediate relaunch after job {fail_job} failed"
            );
        }

        // Release the hoarder and stop cleanly.
        kill(&mut host, 2);
        while let Some(asked) = host.next_request() {
            host.answer(asked, DONE);
        }
        stop(host);
    })
}
#[test]
fn a_failed_launch_frees_its_memory_before_reporting_on_one_cpu() {
    failed_launch_frees_its_memory(
        "a_failed_launch_frees_its_memory_before_reporting_on_one_cpu",
        1,
    )
}
#[test]
fn a_failed_launch_frees_its_memory_before_reporting_on_two_cpus() {
    failed_launch_frees_its_memory(
        "a_failed_launch_frees_its_memory_before_reporting_on_two_cpus",
        2,
    )
}

/// So many watch one thing: 60 holds of 64.
const MANY: usize = 60 * 64;
/// The one after so many wakes the program.
const WAKES: usize = 1_000;
static HEARD: AtomicUsize = AtomicUsize::new(0);
/// So many have heard of it.
struct SoMany(usize);
impl State for SoMany {
    type Shared = ();
    type Want = usize;
    type Got = ();
    const NAME: &'static str = "so many have heard";
    fn ready(&self, _: &(), many: &usize) -> bool {
        self.0 >= *many
    }
    fn take(&mut self, _: &(), _: &usize) {}
}
static SO_MANY: LazyLock<Gate<SoMany, ObjectL, Machine>> = LazyLock::new(|| Gate::new(SoMany(0)));
struct Hears(Node<Shown<There>, ObjectL, Machine>);
impl Pooled for Hears {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Observer<Shown<There>> for Hears {
    type Ref = Ref<Self>;
    fn granted(_: &Ref<Self>, at: &mut At<'_, Drain>, (): ()) {
        /// More than a slice.
        const LONG: u64 = FakeCpu::HZ;
        let heard = HEARD.fetch_add(1, Relaxed) + 1;
        match heard {
            WAKES | MANY => SO_MANY.with(at, |many, _| many.0 = heard),
            // An old alarm rings before the wake, so that it doesn't help. And two holds after it, its slice is surely over.
            _ if heard + 128 == WAKES || heard == WAKES + 128 => {
                FakeCpu::skip_to(Ticks(FakeCpu::now().0 + LONG))
            }
            _ => {}
        }
    }
}
/// A program changes something at a drain point, and thousands watch that. So the kernel's own thread tells nearly all of them, and one of the
/// first wakes the program.
fn shows_it_to_many(cx: &mut Cx<'_, Machine>, rests: &'static Rests<Machine>) {
    static THINGS: LazyLock<Pool<Watching<There, Machine>>> = LazyLock::new(Pool::new::<Machine>);
    static ALL: LazyLock<Pool<Hears>> = LazyLock::new(Pool::new::<Machine>);
    FakeCpu::let_the_clock_run();
    let mut shown = Shown::new(There::Nothing);
    let thing = Watching::new(&mut cx.at, &THINGS, rests, shown).expect("room");
    let wants = Wants {
        counts: There::Something,
        until: Awaits::Something,
    };
    for _ in 0..MANY {
        let one = Ref::new(&mut cx.at, &ALL, Hears(Node::new())).expect("room");
        thing.enrol(&mut cx.at, &one, |one: &Hears| &one.0, wants)
    }
    let now = shown.becomes(There::Something, Comes::More).expect("news");
    Watching::shows_without_a_pause(&thing, &mut cx.at.lend::<Drain>(), now);
    let mut waits_for = |many| {
        let got = SO_MANY.wait(&mut cx.at, &cx.me, many, Until::default());
        got.expect("nobody kills it");
        HEARD.load(Relaxed)
    };
    let heard = waits_for(WAKES);
    println!("{heard} of {MANY}");
    assert!(
        heard < MANY,
        "{heard} had heard before the program got the CPU"
    );
    assert_eq!(waits_for(MANY), MANY, "all of them hear in the end")
}
/// One CPU. The kernel's own thread has much to do, and wakes a program in the middle of that. The program has its turn after a slice, as beside another
/// program, and not only once all is done.
#[test]
fn whoever_the_rests_wake_gets_the_cpu() {
    alone("whoever_the_rests_wake_gets_the_cpu", || {
        let mut host = boot_probe(1, 16 << 20);
        launch_as(&mut host, PROBE, 1, [0, 0, 0], &[WATCHED_BY_MANY]);
        while let Some(asked) = host.next_request() {
            host.answer(asked, DONE)
        }
        stop(host)
    })
}
