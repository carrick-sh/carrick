//! The rows of slice 2's processes, with a personality of their own. As in the files beside this one, the machine's first
//! thread runs each.
use super::*;
use carrick_ladder::toy::{EXIT, PASS, ToyRegs};

pub const KIN: PersonalityName = PersonalityName::of(b"kin");

/// Runs the row, if it's one of these.
pub(super) fn row(row: &mut Row<'_, '_, '_>, test: &str) -> bool {
    match test {
        "who_gives_way_goes_last" => who_gives_way_goes_last(row),
        "a_long_loop_breathes" => a_long_loop_breathes(row),
        "a_personality_changes_a_thread_pointer" => a_personality_changes_a_thread_pointer(row),
        _ => return false,
    }
    true
}
fn launch(row: &mut Row<'_, '_, '_>, does: Kins) -> Ref<Process<Machine>> {
    let new = row.try_to_launch(KIN, bytes_of(&[does as u32]));
    new.unwrap_or_else(|why| panic!("no {does:?}: {why:?}"))
}
/// The other CPU has a thread that keeps it until [`let_go`]. So all that follows happens on this one.
fn keep_the_other_cpu(row: &mut Row<'_, '_, '_>) -> Ref<Process<Machine>> {
    KEEPS.store(true, Relaxed);
    let keeper = launch(row, Kins::KeepsItsCpu);
    spin_until(|| KEPT.load(Acquire));
    keeper
}
fn let_go(row: &mut Row<'_, '_, '_>, keeper: &Process<Machine>) {
    KEEPS.store(false, Relaxed);
    row.end_of(keeper);
    KEPT.store(false, Relaxed)
}

/// Three take turns on one CPU, and each always goes behind the other two.
fn who_gives_way_goes_last(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        let keeper = keep_the_other_cpu(row);
        let all = [Kins::First, Kins::Second, Kins::Third].map(|one| launch(row, one));
        all.iter().for_each(|one| _ = row.end_of(one));
        let order = ORDER.swap(0, Relaxed);
        assert_eq!(order, 123_123_123, "they ran in this order");
        let_go(row, &keeper);
        round_done()
    }
}
/// It loops in the kernel, and we need its CPU to kill it.
fn a_long_loop_breathes(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        let keeper = keep_the_other_cpu(row);
        let looper = launch(row, Kins::Loops);
        row.wait_for_turn(FIRST);
        turn().with(row.at, |turn, _| turn.0 = 0);
        looper.end(row.at, Kill::Asked);
        IS_KILLED.store(true, Relaxed);
        assert_eq!(row.end_of(&looper), KILLED, "how it left");
        IS_KILLED.store(false, Relaxed);
        let_go(row, &keeper);
        round_done()
    }
}
/// The program keeps a number in a vector register and in its thread pointer, over 100 pairs of calls. It says when
/// one isn't there any more.
fn a_personality_changes_a_thread_pointer(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        let all = [Kins::Keeps, Kins::Changes].map(|one| launch(row, one));
        let [looked_at, changed] = all.map(|one| row.end_of(&one));
        assert_eq!(looked_at, WELL, "how the program left that was looked at");
        let lost = End {
            how: How::Exited,
            code: 2,
        };
        assert_eq!(
            changed, lost,
            "how the program with another thread pointer left"
        );
        round_done()
    }
}

/// Whether somebody is to keep his CPU, and whether he has it.
static KEEPS: AtomicBool = AtomicBool::new(false);
static KEPT: AtomicBool = AtomicBool::new(false);
/// Who has run so far, a digit for each time.
static ORDER: AtomicU32 = AtomicU32::new(0);
/// The program that loops in the kernel has been killed.
static IS_KILLED: AtomicBool = AtomicBool::new(false);

/// What a program of these rows does. It's all that its payload says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Kins {
    KeepsItsCpu,
    /// These note their number and give way, three times.
    First,
    Second,
    Third,
    /// In the kernel, until its program is killed.
    Loops,
    /// Loads `toy_keeps`. At every second call its role looks at the thread pointer.
    Keeps,
    /// The same, and once its role changes it.
    Changes,
}
impl Kins {
    fn read(payload: &[u8]) -> Kins {
        let all = [
            Kins::KeepsItsCpu,
            Kins::First,
            Kins::Second,
            Kins::Third,
            Kins::Loops,
            Kins::Keeps,
            Kins::Changes,
        ];
        let what = Cursor::new(payload).take::<u32>();
        let one = all.into_iter().find(|one| Some(*one as u32) == what);
        one.unwrap_or_else(|| panic!("no row launches {what:?}"))
    }
}

pub(super) struct Kin {
    threads: Pool<KinThread>,
    processes: Pool<KinProcess>,
}
impl Kin {
    pub(super) fn new() -> Kin {
        Kin {
            threads: Pool::new::<Machine>(),
            processes: Pool::new::<Machine>(),
        }
    }
    fn takes_turns(&self, cx: &mut Cx<'_, Machine>, number: u32) {
        for _ in 0..3 {
            ORDER.store(ORDER.load(Relaxed) * 10 + number, Relaxed);
            cx.give_way()
        }
    }
    /// Each time it drops an object, which goes at the next drain point. The first two times nobody waits for this
    /// CPU: a change of threads would be a drain point too. The third time the first thread does, and kills us.
    fn loops(&self, cx: &mut Cx<'_, Machine>) {
        for time in 0..3 {
            if time == 2 {
                turn().with(&mut cx.at, |turn, _| turn.0 = FIRST)
            }
            drop(new_bell(&mut cx.at, bells(), false));
            let killed = cx.breathe().is_err();
            assert_eq!(
                bells().live(),
                0,
                "what the loop has dropped is still there"
            );
            if killed {
                return;
            }
            let goes_on = IS_KILLED.load(Relaxed);
            assert!(!goes_on, "the loop of a killed program goes on")
        }
        panic!("nobody else has had this CPU")
    }
}
impl Personality<Machine> for Kin {
    fn name(&self) -> PersonalityName {
        KIN
    }
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Machine>,
    ) -> Result<Roles<Machine>, StartError> {
        let process = Ref::new(at, &self.processes, KinProcess)?;
        let thread = KinThread {
            does: Kins::read(&what.payload),
            calls: AtomicU32::new(0),
        };
        let thread = Ref::new(at, &self.threads, thread)?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<Machine>),
            thread: as_dyn!(thread, dyn ThreadRole<Machine>),
        })
    }
    /// A program that has done all it does here says that it never loaded.
    fn load(&self, cx: &mut Cx<'_, Machine>, what: &Launch<Machine>) -> Result<(), StartError> {
        match Kins::read(&what.payload) {
            Kins::KeepsItsCpu => {
                KEPT.store(true, Release);
                spin_until(|| !KEEPS.load(Relaxed))
            }
            Kins::First => self.takes_turns(cx, 1),
            Kins::Second => self.takes_turns(cx, 2),
            Kins::Third => self.takes_turns(cx, 3),
            Kins::Loops => self.loops(cx),
            Kins::Keeps | Kins::Changes => return load_code(cx, toy!("toy_keeps")),
        }
        Err(StartError::BadProgram)
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        Ok(())
    }
}

struct KinThread {
    does: Kins,
    /// How many calls it has made.
    calls: AtomicU32,
}
impl KinThread {
    /// `toy_keeps` puts the answer of its first call into both registers, and looks for it after the second.
    fn answers(&self, cx: &mut Cx<'_, Machine>) {
        let calls = self.calls.fetch_add(1, Relaxed);
        let number = cx.thread().id().0 << 32 | u64::from(calls / 2);
        if calls % 2 == 1 {
            let changes = self.does == Kins::Changes && calls == 99;
            cx.extra(|extra| {
                let kept = thread_pointer(extra);
                assert_eq!(*kept, number, "the kernel sees another thread pointer");
                if changes {
                    *kept += 1
                }
            })
        }
        cx.regs().answer(number)
    }
}
#[cfg(target_arch = "x86_64")]
fn thread_pointer(extra: &mut <Cpu as Arch>::Extra) -> &mut u64 {
    &mut extra.fs_base
}
#[cfg(target_arch = "aarch64")]
fn thread_pointer(extra: &mut <Cpu as Arch>::Extra) -> &mut u64 {
    &mut extra.tpidr
}
impl Pooled for KinThread {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ThreadRole<Machine> for KinThread {
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        match cx.regs().call() {
            [PASS, ..] => self.answers(cx),
            [EXIT, code, _] => cx.end_process(End {
                how: How::Exited,
                code: code as u32,
            }),
            call => panic!("no program of these rows calls {call:?}"),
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
struct KinProcess;
impl Pooled for KinProcess {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ProcessRole<Machine> for KinProcess {
    fn ending(&self, _: &mut LastOut<'_, Machine>, _: End) {}
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, out: &mut StallReport) {
        write!(out, "a process of slice 2's rows").expect("room for that")
    }
}
