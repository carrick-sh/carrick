//! The rows of a process that becomes another program, with a personality of their own. As in the files beside this one,
//! the machine's first thread runs each.
//!
//! A real personality loads the new program before it asks for [`narrow`](Cx::narrow). These load it into the new space
//! afterwards, because nothing here is about a load.
use super::*;
use carrick_arch::Pages;
use carrick_kernel::Named;
use carrick_kernel::Sole;
use carrick_ladder::toy::{EXIT, PASS, ToyRegs};
use carrick_mem::Space;
use carrick_sync::Killed;

pub const EXEC: PersonalityName = PersonalityName::of(b"exec");

/// Runs the row, if it's one of these.
pub(super) fn row(row: &mut Row<'_, '_, '_>, test: &str) -> bool {
    match test {
        "a_program_becomes_another" => a_program_becomes_another(row),
        "a_process_keeps_its_peak" => a_process_keeps_its_peak(row),
        "a_kill_beside_a_commit" => a_kill_beside_a_commit(row),
        "a_program_changes_2000_times" => a_program_changes_2000_times(row),
        "an_old_space_goes_from_every_cpu" => an_old_space_goes_from_every_cpu(row),
        "an_old_space_has_to_be_released" => {
            let forgets = launch(row, Execs::ForgetsTheOldOne, 0);
            row.end_of(&forgets);
        }
        "a_process_has_to_be_reopened" => {
            let forgets = launch(row, Execs::ForgetsToReopen, 0);
            row.end_of(&forgets);
        }
        "a_sole_is_only_its_own_threads" => a_sole_is_only_its_own_threads(row),
        _ => return false,
    }
    true
}
fn launch(row: &mut Row<'_, '_, '_>, does: Execs, how: u32) -> Ref<Process<Machine>> {
    let new = row.try_to_launch(EXEC, bytes_of(&[does as u32, how]));
    new.unwrap_or_else(|why| panic!("no {does:?}: {why:?}"))
}

/// Three programs one after the other, in one process. Each begins with nothing in its registers, its vector registers
/// or its thread pointer. The first two are in the middle of something as they go.
fn a_program_becomes_another(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        let process = launch(row, Execs::Becomes, 2);
        assert_eq!(row.end_of(&process), WELL, "how the last one left");
        let programs = PROGRAMS.swap(0, Relaxed);
        assert_eq!(programs, 3, "how many programs it has been");
        round_done()
    }
}
/// How many pages a process had at most stays when its memory goes: as it becomes another program, and as it ends. The first of these
/// becomes another one once, and the second never does.
fn a_process_keeps_its_peak(row: &mut Row<'_, '_, '_>) {
    for n in 0..rounds() {
        AT_MOST.store(0, Relaxed);
        let process = launch(row, Execs::Becomes, n % 2);
        assert_eq!(row.end_of(&process), WELL, "how it left");
        PROGRAMS.store(0, Relaxed);
        let most = AT_MOST.load(Relaxed);
        assert_ne!(most, 0, "a program has pages");
        let Pages(said) = process.most_pages(row.at);
        assert_eq!(said, most, "the most pages of a process that has ended");
        round_done()
    }
}
/// The kill comes before each step of an exec, and after the last. Whenever it comes, nobody loses it, and the new
/// program never makes a call.
fn a_kill_beside_a_commit(row: &mut Row<'_, '_, '_>) {
    for n in 0..rounds() {
        let process = launch(row, Execs::IsKilled, n % 4);
        assert_eq!(row.end_of(&process), KILLED, "how it left");
        round_done()
    }
}
/// One process, which goes on as another program each time.
fn a_program_changes_2000_times(row: &mut Row<'_, '_, '_>) {
    let process = launch(row, Execs::ChangesOften, 0);
    assert_eq!(row.end_of(&process), WELL, "how the last one left");
}
/// The program has been on this CPU, which now runs a thread of the kernel's own and so has let go of the program's space. The
/// program goes on at the other CPU, and becomes another there. The old space goes at once.
fn an_old_space_goes_from_every_cpu(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        STEP.store(0, Relaxed);
        let keeper = launch(row, Execs::KeepsItsCpu, 0);
        spin_until(|| STEP.load(Acquire) == 1);
        let process = launch(row, Execs::Moves, 0);
        row.wait_for_turn(FIRST);
        turn().with(row.at, |turn, _| turn.0 = 0);
        // The other CPU is free now, and takes the program.
        STEP.store(2, Release);
        spin_until(|| STEP.load(Acquire) == 3);
        assert_eq!(row.end_of(&process), WELL, "how the program left");
        row.end_of(&keeper);
        round_done()
    }
}
/// One program leaves its proof where another finds it.
fn a_sole_is_only_its_own_threads(row: &mut Row<'_, '_, '_>) {
    let lends = launch(row, Execs::LendsItsSole, 0);
    row.wait_for_turn(FIRST);
    let borrows = launch(row, Execs::BorrowsASole, 0);
    row.end_of(&borrows);
    lends.end(row.at, Kill::Asked);
    row.end_of(&lends);
}

/// How many programs have made their first call.
static PROGRAMS: AtomicU32 = AtomicU32::new(0);
/// The most pages of the last program, as it said itself at its last call.
static AT_MOST: AtomicUsize = AtomicUsize::new(0);
/// How far `an_old_space_goes_from_every_cpu` has come.
static STEP: AtomicU32 = AtomicU32::new(0);
/// A thread's number, as a [`Sole`] has it, for `a_sole_is_only_its_own_threads`.
static LENT: AtomicPtr<Gate<Lent, ObjectL, Machine>> = AtomicPtr::new(null_mut());
struct Lent(Option<Sole>);
impl State for Lent {
    type Shared = ();
    type Want = ();
    type Got = Sole;
    const NAME: &'static str = "another thread's proof";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0.is_some()
    }
    fn take(&mut self, _: &(), _: &()) -> Sole {
        self.0.take().expect("`ready` said so")
    }
}
fn lent() -> &'static Gate<Lent, ObjectL, Machine> {
    // SAFETY: `Exec::new` stored it before there was a thread, and it stays.
    unsafe { &*LENT.load(Relaxed) }
}

/// What a program of these rows does. It's all that its payload says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Execs {
    KeepsItsCpu,
    /// All that follow load `toy_keeps`, and do something else at a call. This one becomes the same program again in the
    /// middle, so many times.
    Becomes,
    IsKilled,
    ChangesOften,
    Moves,
    ForgetsTheOldOne,
    ForgetsToReopen,
    LendsItsSole,
    BorrowsASole,
}
impl Execs {
    fn read(payload: &[u8]) -> (Execs, u32) {
        let all = [
            Execs::KeepsItsCpu,
            Execs::Becomes,
            Execs::IsKilled,
            Execs::ChangesOften,
            Execs::Moves,
            Execs::ForgetsTheOldOne,
            Execs::ForgetsToReopen,
            Execs::LendsItsSole,
            Execs::BorrowsASole,
        ];
        let mut payload = Cursor::new(payload);
        let (what, how) = (payload.take::<u32>(), payload.take::<u32>());
        let one = all.into_iter().find(|one| Some(*one as u32) == what);
        one.zip(how)
            .unwrap_or_else(|| panic!("no row launches {what:?}"))
    }
}

pub(super) struct Exec {
    /// For the rows of `members.rs`. A kernel file has room for four personalities, so those have none of their own.
    crew: members::Crew,
    /// For the rows of `operations.rs`.
    pipes: operations::Plumber,
    threads: Pool<ExecThread>,
    processes: Pool<ExecProcess>,
}
impl Exec {
    pub(super) fn new(kinds: &Kinds<Machine>, at: &mut At<'_, Top>) -> Result<Exec, TakeError> {
        let lent = Machine::memory().keep(at, Gate::new(Lent(None)))?;
        LENT.store(ptr::from_ref(lent).cast_mut(), Relaxed);
        Ok(Exec {
            crew: members::Crew::new(),
            pipes: operations::Plumber::new(kinds, at)?,
            threads: Pool::new::<Machine>(),
            processes: Pool::new::<Machine>(),
        })
    }
}
impl Named for Exec {
    const NAME: PersonalityName = EXEC;
}
impl Personality<Machine> for Exec {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Machine>,
    ) -> Result<Roles<Machine>, StartError> {
        if let Some(roles) = self.crew.admit(at, &what.payload) {
            return Ok(roles?);
        }
        if let Some(roles) = self.pipes.admit(at, &what.payload) {
            return Ok(roles?);
        }
        let (does, how) = Execs::read(&what.payload);
        let process = Ref::new(at, &self.processes, ExecProcess)?;
        let thread = ExecThread {
            does,
            how: AtomicU32::new(how),
            calls: AtomicU32::new(0),
            was_on: AtomicU32::new(NOWHERE),
        };
        let thread = Ref::new(at, &self.threads, thread)?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<Machine>),
            thread: as_dyn!(thread, dyn ThreadRole<Machine>),
        })
    }
    fn audit(&self, idle: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        self.pipes.audit(idle)
    }
}

struct ExecThread {
    does: Execs,
    how: AtomicU32,
    /// How many calls the program has made. The next program begins again.
    calls: AtomicU32,
    /// The CPU of its first call.
    was_on: AtomicU32,
}
/// Where somebody may come between the steps of an exec.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Between {
    TheOldProgramAndNarrow,
    NarrowAndCommit,
    CommitAndReopen,
    ReopenAndTheNewProgram,
}
impl ExecThread {
    /// Goes on as `toy_keeps`, from its beginning.
    fn exec(
        &self,
        cx: &mut Cx<'_, Machine>,
        mut beside: impl FnMut(&mut Cx<'_, Machine>, Between),
    ) -> Result<(), Killed> {
        let new = Space::new(&mut cx.at).expect("memory for a space");
        beside(cx, Between::TheOldProgramAndNarrow);
        let sole = cx.narrow()?;
        beside(cx, Between::NarrowAndCommit);
        let before = cx.process().most_pages(&mut cx.at);
        let old = cx.commit_space(&sole, new);
        let after = cx.process().most_pages(&mut cx.at);
        assert_eq!(after, before, "the most pages after an exec");
        match load_code(cx, toy!("toy_keeps")) {
            Ok(()) | Err(StartError::Killed) => {}
            Err(why) => panic!("no program: {why:?}"),
        }
        cx.begin_extra();
        self.calls.store(0, Relaxed);
        beside(cx, Between::CommitAndReopen);
        cx.reopen(sole);
        old.release(&mut cx.at, &cx.me);
        beside(cx, Between::ReopenAndTheNewProgram);
        Ok(())
    }
    /// `toy_keeps` puts the answer of its first call into two registers and on its stack, and looks for it after the
    /// second.
    fn answers(&self, cx: &mut Cx<'_, Machine>, calls: u32) {
        let how = self.how.load(Relaxed);
        if calls == 0 {
            PROGRAMS.fetch_add(1, Relaxed);
        }
        AT_MOST.store(cx.process().most_pages(&mut cx.at).0, Relaxed);
        if calls == 101 && how > 0 {
            self.how.store(how - 1, Relaxed);
            return self.exec(cx, |_, _| {}).expect("nobody kills it");
        }
        cx.regs().answer(u64::from(how) << 32 | 0x5a5a)
    }
    fn is_killed(&self, cx: &mut Cx<'_, Machine>) {
        let when = match self.how.load(Relaxed) {
            0 => Between::TheOldProgramAndNarrow,
            1 => Between::NarrowAndCommit,
            2 => Between::CommitAndReopen,
            _ => Between::ReopenAndTheNewProgram,
        };
        self.how.store(NEW_AND_KILLED, Relaxed);
        let kill = |cx: &mut Cx<'_, Machine>, now| {
            if now == when {
                cx.process().end(&mut cx.at, Kill::Asked)
            }
        };
        let done = self.exec(cx, kill);
        let too_early = when == Between::TheOldProgramAndNarrow;
        assert_eq!(done.is_err(), too_early, "the kill came before `narrow`");
    }
    /// All that it frees is back at the next drain point, because no other CPU has had the space. So after every 100
    /// changes just as much is out.
    fn changes_often(&self, cx: &mut Cx<'_, Machine>) {
        let out = |cx: &mut Cx<'_, Machine>| {
            cx.breathe().expect("nobody kills it");
            [
                left(Count::FrameOut, Count::FrameBack),
                left(Count::PieceOut, Count::PieceBack),
                left(Count::StackOut, Count::StackBack),
            ]
        };
        let n = self.how.fetch_add(1, Relaxed);
        if n == rounds() {
            return cx.end_process(WELL);
        }
        self.exec(cx, |_, _| {}).expect("nobody kills it");
        round_done();
        if n + 1 == 100 {
            // The other CPU may still be at clearing away the program that every row begins with there, or the first
            // thread at launching us. Whatever they give back later would be in our first count, and in no other. Once
            // that CPU is idle, both are over.
            let other = 1 - Cpu::cpu().id.0;
            spin_until(|| last_event(other) == Event::Idle as u32);
            EARLIER
                .iter()
                .zip(out(cx))
                .for_each(|(at, n)| at.store(n, Relaxed))
        } else if (n + 1).is_multiple_of(100) {
            let earlier = [0, 1, 2].map(|n| EARLIER[n].load(Relaxed));
            assert_eq!(out(cx), earlier, "frames, pieces and stacks that are out")
        }
    }
    /// The first call is on the first thread's CPU, and all others are on the other one.
    fn moves(&self, cx: &mut Cx<'_, Machine>, calls: u32) {
        let here = Cpu::cpu().id.0;
        if calls == 0 {
            self.was_on.store(here, Relaxed);
            turn().with(&mut cx.at, |turn, _| turn.0 = FIRST);
            // The first thread comes before us, and keeps this CPU.
            cx.give_way();
            assert_ne!(Cpu::cpu().id.0, here, "it's still on its first CPU")
        }
        let frames = || left(Count::FrameOut, Count::FrameBack);
        let before = frames();
        self.exec(cx, |_, _| {}).expect("nobody kills it");
        cx.breathe().expect("nobody kills it");
        assert_eq!(
            frames(),
            before,
            "the old space stays, and only a CPU has it"
        );
        STEP.store(3, Release);
        cx.end_process(WELL)
    }
}
/// The [`how`](ExecThread::how) of a program that nobody is to hear of.
const NEW_AND_KILLED: u32 = u32::MAX;
/// What was out after the first 100 changes.
static EARLIER: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

impl Pooled for ExecThread {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ThreadRole<Machine> for ExecThread {
    fn load(&self, cx: &mut Cx<'_, Machine>, _: &Bytes<Machine>) -> Result<(), StartError> {
        if self.does == Execs::KeepsItsCpu {
            keeps_no_memory(cx);
            STEP.store(1, Release);
            spin_until(|| STEP.load(Acquire) == 2);
            return Err(StartError::BadProgram);
        }
        load_code(cx, toy!("toy_keeps"))
    }
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        match cx.regs().call() {
            [PASS, ..] => {}
            [EXIT, code, _] => {
                return cx.end_process(End {
                    how: How::Exited,
                    code: code as u32,
                });
            }
            call => panic!("no program of these rows calls {call:?}"),
        }
        let calls = self.calls.fetch_add(1, Relaxed);
        match self.does {
            Execs::KeepsItsCpu => unreachable!("it does all it does as it loads"),
            Execs::Becomes => self.answers(cx, calls),
            Execs::IsKilled => {
                let how = self.how.load(Relaxed);
                assert_ne!(how, NEW_AND_KILLED, "the program of a killed exec runs");
                self.is_killed(cx)
            }
            Execs::ChangesOften => self.changes_often(cx),
            Execs::Moves => self.moves(cx, calls),
            Execs::ForgetsTheOldOne => {
                let new = Space::new(&mut cx.at).expect("memory for a space");
                let sole = cx.narrow().expect("nobody kills it");
                drop(cx.commit_space(&sole, new));
                cx.reopen(sole);
                cx.end_process(WELL)
            }
            Execs::ForgetsToReopen => {
                let new = Space::new(&mut cx.at).expect("memory for a space");
                let sole = cx.narrow().expect("nobody kills it");
                cx.commit_space(&sole, new).release(&mut cx.at, &cx.me);
                drop(sole);
                cx.end_process(WELL)
            }
            Execs::LendsItsSole => {
                let sole = cx.narrow().expect("nobody kills it");
                lent().with(&mut cx.at, |lent, _| lent.0 = Some(sole));
                turn().with(&mut cx.at, |turn, _| turn.0 = FIRST);
                let killed = turn().wait(&mut cx.at, &cx.me, NOBODYS, Until::default());
                assert!(killed.is_err(), "it isn't its turn")
            }
            Execs::BorrowsASole => {
                let new = Space::new(&mut cx.at).expect("memory for a space");
                let sole = lent().wait(&mut cx.at, &cx.me, (), Until::default());
                let sole = sole.expect("nobody kills it");
                cx.commit_space(&sole, new).release(&mut cx.at, &cx.me);
                cx.reopen(sole);
                cx.end_process(WELL)
            }
        }
    }
    fn trouble(&self, _: &mut Cx<'_, Machine>, trouble: Trouble) {
        panic!("no program of these rows makes a mistake: {trouble:?}")
    }
    fn attention(&self, _: &mut Cx<'_, Machine>, _: Alerts) {
        unreachable!("nobody posts an alert")
    }
    fn ending(&self, _: &mut Exiting<'_, Machine>) {}
}
struct ExecProcess;
impl Pooled for ExecProcess {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ProcessRole<Machine> for ExecProcess {
    fn ending(&self, _: &mut LastOut<'_, Machine>, _: End) {}
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, out: &mut StallReport) {
        write!(out, "a process that becomes another program").expect("room for that")
    }
}
