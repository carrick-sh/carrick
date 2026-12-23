//! The tests of `kernel/rows.rs`. The machine's first thread runs each, and launches the programs that it
//! needs. No program ever leaves `load`: there it has a thread, a process and an empty space.
use carrick_arch::{Arch, CpuId, Frame, HaltCode, PAGE};
use carrick_bare::Shared;
#[cfg(target_arch = "aarch64")]
use carrick_cpu_arm64::note;
#[cfg(target_arch = "x86_64")]
use carrick_cpu_x86::note;
use carrick_kernel::{
    AllIdle, Ask, Cx, Exiting, Finding, Kernel, LastOut, Launch, Personality, Process, ProcessRole,
    Real, Roles, StallReport, ThreadRole, Trouble, panicked, run_with,
};
use carrick_ladder::{kernels::ROWS, one_each::Cpu};
use carrick_mem::{Bytes, Pool, Pooled, Ref, as_dyn};
use carrick_sync::{Alerts, At, Current, Drain, Ended, Gate, ObjectL, State, Ticks, Top, Until};
use carrick_wire::{BootRecord, Count, ElfNote, End, How, PersonalityName, StartError, TraceRing};
use core::{
    hint::spin_loop,
    panic::PanicInfo,
    ptr::{self, null_mut},
    sync::atomic::{
        AtomicBool, AtomicPtr, AtomicU32,
        Ordering::{AcqRel, Acquire, Relaxed, Release},
    },
};

type Machine = Real<Cpu>;

static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(null_mut());
fn record() -> &'static BootRecord {
    // SAFETY: `kernel_main` stored it first of all, and nobody writes to it.
    unsafe { &*RECORD.load(Relaxed) }
}
#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(ptr::from_ref(record).cast_mut(), Relaxed);
    run_with::<Cpu>(
        record,
        cpu,
        |kinds, at| kinds.add(at, Rows::new()),
        first,
        quiet,
    )
}
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    panicked::<Cpu>(record(), info)
}
#[used]
#[unsafe(link_section = ".note.carrick")]
static NOTE: ElfNote = note([ROW, NOBODY, NOBODY, NOBODY]);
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
        "two_threads_pass_a_token" => row.together([Does::Pass(0), Does::Pass(1)]),
        "a_load_that_fails_ends_the_process" => row.a_load_that_fails_ends_the_process(),
        "a_panic_is_recorded" => row.together([Does::Panic, Does::End(StartError::BadProgram)]),
        "nothing_is_left_after_a_program" => row.nothing_is_left_after_a_program(),
        "a_wait_ends_in_time_on_an_idle_cpu" => row.a_wait_ends_in_time_on_an_idle_cpu(),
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
        let left = total(made) - total(gone);
        assert!(left == 0, "{left} {what} never came back");
    }
    Cpu::halt(HaltCode::DONE)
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

struct Row<'a, 'b> {
    at: &'a mut At<'b, Top>,
    me: &'a Current<'b, Machine>,
    kernel: &'static Kernel<Machine>,
}
impl Row<'_, '_> {
    fn launch(&mut self, does: Does) -> Ref<Process<Machine>> {
        let new = self.try_to_launch(ROW, does);
        new.unwrap_or_else(|why| panic!("no {does:?}: {why:?}"))
    }
    fn try_to_launch(
        &mut self,
        personality: PersonalityName,
        does: Does,
    ) -> Result<Ref<Process<Machine>>, StartError> {
        let what = Launch {
            personality,
            payload: Bytes::new(self.at, &does.bytes())?,
            stdio: [None, None, None],
        };
        self.kernel.launch(self.at, what)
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
            let nobody = self.try_to_launch(NOBODY, Does::Meet);
            assert_eq!(nobody.err(), Some(StartError::NoPersonality));
            round_done();
        }
    }
    fn nothing_is_left_after_a_program(&mut self) {
        for _ in 0..rounds() {
            self.together([
                Does::Pass(0),
                Does::Pass(1),
                Does::End(StartError::NoMemory),
            ]);
            round_done();
        }
    }
    /// Nothing else is going on, so only the CPU's own alarm can wake anybody.
    fn a_wait_ends_in_time_on_an_idle_cpu(&mut self) {
        let never = Gate::<Never, ObjectL, Machine>::new(Never);
        let mut latest = 0;
        for n in 0..u64::from(rounds()) {
            // Up to 0.2 ms, and sometimes over before it begins.
            let deadline = Ticks(Cpu::now().0 + record().counter_hz / 5_000 * (n % 16) / 15);
            let until = Until {
                deadline: Some(deadline),
                accept: Alerts::NONE,
            };
            let end = never.wait(self.at, self.me, (), until);
            assert!(matches!(end, Err(Ended::TimedOut)), "{end:?}");
            let now = Cpu::now();
            assert!(now >= deadline, "too early");
            latest = latest.max(now.0 - deadline.0);
            round_done();
        }
        shared().out[1].store(latest * 1_000_000 / record().counter_hz, Relaxed);
    }
}

/// What a program does. It's all that its payload says.
#[derive(Clone, Copy, Debug)]
enum Does {
    Meet,
    /// Waits for its turn and hands it to the other one, again and again.
    Pass(u8),
    End(StartError),
    Panic,
}
impl Does {
    fn bytes(self) -> [u8; 2] {
        match self {
            Does::Meet => [0, 0],
            Does::Pass(who) => [1, who],
            Does::End(why) => [2, why as u8],
            Does::Panic => [3, 0],
        }
    }
    fn read(bytes: &[u8]) -> Does {
        match *bytes {
            [0, 0] => Does::Meet,
            [1, who] => Does::Pass(who),
            [2, 1] => Does::End(StartError::NoMemory),
            [2, 3] => Does::End(StartError::BadProgram),
            [2, 4] => Does::End(StartError::Killed),
            [3, 0] => Does::Panic,
            _ => panic!("no row launches {bytes:?}"),
        }
    }
}

/// Whose turn it is.
struct Turn(u8);
impl State for Turn {
    type Want = u8;
    type Got = ();
    const NAME: &'static str = "the token";
    fn ready(&self, who: &u8) -> bool {
        self.0 == *who
    }
    fn take(&mut self, _: &u8) {}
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

struct Rows {
    turn: Gate<Turn, ObjectL, Machine>,
    met: AtomicU32,
    threads: Pool<Role>,
    processes: Pool<Role>,
}
impl Rows {
    fn new() -> Rows {
        Rows {
            turn: Gate::new(Turn(0)),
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
    fn pass(&self, cx: &mut Cx<'_, Machine>, who: u8) -> Result<(), StartError> {
        let times = if ROWS[shared().test.load(Relaxed) as usize].name == "two_threads_pass_a_token"
        {
            rounds() / 2
        } else {
            3
        };
        for _ in 0..times {
            let mine = self.turn.wait(&mut cx.at, &cx.me, who, Until::default());
            mine.or(Err(StartError::Killed))?;
            round_done();
            self.turn.with(&mut cx.at, |turn, _| turn.0 = 1 - who);
        }
        Ok(())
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
    /// A program that is done says that it never loaded, because T4a has no other end.
    fn load(&self, cx: &mut Cx<'_, Machine>, what: &Launch<Machine>) -> Result<(), StartError> {
        match Does::read(&what.payload) {
            Does::Meet => self.meet(),
            Does::Pass(who) => self.pass(cx, who)?,
            Does::End(why) => return Err(why),
            Does::Panic => panic!("a program's thread gives up"),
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
    fn syscall(&self, _: &mut Cx<'_, Machine>, _: u16) {
        unreachable!()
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
