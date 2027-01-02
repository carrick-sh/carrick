//! The rows of slice 2's processes, with a personality of their own. As in the files beside this one, the machine's first
//! thread runs each.
use super::*;
use carrick_kernel::Named;
use carrick_kernel::{Description, ForkReady};
use carrick_ladder::{
    hoard::{ENOUGH, Free, Hoard, SIZES},
    toy::{EXIT, PASS, ToyRegs},
};
use carrick_mem::{Goes, NoFork};
use carrick_sync::{FamilyL, Killed};
use core::mem;

pub const KIN: PersonalityName = PersonalityName::of(b"kin");

/// Runs the row, if it's one of these.
pub(super) fn row(row: &mut Row<'_, '_, '_>, test: &str) -> bool {
    match test {
        "who_gives_way_goes_last" => who_gives_way_goes_last(row),
        "a_long_loop_breathes" => a_long_loop_breathes(row),
        "a_personality_changes_a_thread_pointer" => a_personality_changes_a_thread_pointer(row),
        "a_load_sets_a_thread_pointer" => a_load_sets_a_thread_pointer(row),
        "a_copy_goes_on_where_it_was" => a_copy_goes_on_where_it_was(row),
        "a_parent_killed_before_the_commit_has_no_child" => {
            a_parent_killed_before_the_commit_has_no_child(row)
        }
        "a_child_killed_before_its_first_step" => a_child_killed_before_its_first_step(row),
        "an_inside_launch_runs" => an_inside_launch_runs(row),
        "an_abandoned_child_leaves_nothing" => an_abandoned_child_leaves_nothing(row),
        "a_fork_without_memory_leaves_nothing" => a_fork_without_memory_leaves_nothing(row),
        "a_container_ends_with_its_first_process" => a_container_ends_with_its_first_process(row),
        "a_container_ends_as_a_process_forks" => a_container_ends_as_a_process_forks(row),
        _ => return false,
    }
    true
}
fn launch(row: &mut Row<'_, '_, '_>, does: Kins) -> Ref<Process<Machine>> {
    launch_with(row, does, 0)
}
/// `how` is for those that do more than one thing.
fn launch_with(row: &mut Row<'_, '_, '_>, does: Kins, how: u32) -> Ref<Process<Machine>> {
    let new = row.try_to_launch(KIN, bytes_of(&[does as u32, how]));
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

/// As a program loads, its role gives it a thread pointer and a vector register, and then sleeps. Meanwhile another program has
/// the CPU, and leaves its own numbers in both. The first one begins with what its role has given it: the kernel looks at its
/// first call, and it says itself that they weren't zero.
fn a_load_sets_a_thread_pointer(row: &mut Row<'_, '_, '_>) {
    let began_with_something = End {
        how: How::Exited,
        code: 3,
    };
    for _ in 0..rounds() {
        let keeper = keep_the_other_cpu(row);
        let loads = launch(row, Kins::SetsAsItLoads);
        row.wait_for_turn(FIRST);
        let other = launch(row, Kins::Keeps);
        assert_eq!(row.end_of(&other), WELL, "how the other program left");
        row.give_turn_to(LOADER);
        assert_eq!(
            row.end_of(&loads),
            began_with_something,
            "how the program left that was given something"
        );
        let_go(row, &keeper);
        round_done()
    }
}

/// Waits until nobody is in the container of that process any more, and says how the first one ended.
fn empty(row: &mut Row<'_, '_, '_>, process: &Process<Machine>) -> End {
    let end = process.container().empty(row.at, row.me, Until::default());
    end.expect("nobody kills the first thread")
}
/// The parent and its copy both go on with what was in their registers, their vector registers, their thread pointer and
/// their stack. In between, the parent leaves other things in this CPU's vector registers.
fn a_copy_goes_on_where_it_was(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        let keeper = keep_the_other_cpu(row);
        let parent = launch(row, Kins::Forks);
        assert_eq!(row.end_of(&parent), WELL, "how the parent left");
        assert_eq!(empty(row, &parent), WELL);
        let_go(row, &keeper);
        round_done()
    }
}
/// Somebody kills it before the fork, after it, or as the commit looks. Only if the kill comes after the commit is there
/// a child, and then that one goes with its container.
fn a_parent_killed_before_the_commit_has_no_child(row: &mut Row<'_, '_, '_>) {
    for n in 0..rounds() {
        let parent = launch_with(row, Kins::IsKilledAsItForks, n % 4);
        assert_eq!(empty(row, &parent), KILLED, "how the parent left");
        round_done()
    }
}
/// In the hold that has made it known, or later, while its parent has the only free CPU.
fn a_child_killed_before_its_first_step(row: &mut Row<'_, '_, '_>) {
    for n in 0..rounds() {
        let keeper = keep_the_other_cpu(row);
        let parent = launch_with(row, Kins::KillsItsChild, n % 2);
        assert_eq!(empty(row, &parent), WELL, "how the parent left");
        let_go(row, &keeper);
        round_done()
    }
}
/// Its program keeps numbers in all kinds of registers over many calls, beside its maker's, which sleeps meanwhile. Then its maker sees how it
/// ended, and goes on with its own.
fn an_inside_launch_runs(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        let maker = launch(row, Kins::LaunchesInside);
        assert_eq!(empty(row, &maker), WELL, "how the maker left");
        round_done()
    }
}
/// Under no lock, under one, and after a sleep in which every CPU was idle. The idle check looks at it then. Or the
/// family refuses it, in the middle of its commit.
fn an_abandoned_child_leaves_nothing(row: &mut Row<'_, '_, '_>) {
    for n in 0..rounds() {
        let parent = launch_with(row, Kins::GivesUp, n % 4);
        assert_eq!(empty(row, &parent), WELL, "how the parent left");
        round_done()
    }
}
/// It fails at each place where it can. The parent goes on, and `quiet` sees whether anything was left behind.
fn a_fork_without_memory_leaves_nothing(row: &mut Row<'_, '_, '_>) {
    let keeper = keep_the_other_cpu(row);
    let parent = launch(row, Kins::HasNoMemory);
    assert_eq!(empty(row, &parent), WELL, "how the parent left");
    let_go(row, &keeper);
    round_done()
}
/// Its child has its program from the start, sleeps for ever, and takes its time to leave.
fn a_container_ends_with_its_first_process(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        LEFT.store(0, Relaxed);
        let first = launch(row, Kins::LeavesAChild);
        assert_eq!(empty(row, &first), WELL, "how the first one left");
        assert_eq!(LEFT.load(Relaxed), 1, "how many children had left by then");
        round_done()
    }
}
/// There are so many processes in it that they aren't all killed in one hold, and the last one forks without a pause.
/// Somebody ends the container, or its first process leaves. That process hears why, wherever it was in its fork.
///
/// First the end comes at any moment. Then the process waits with some children that are ready until the end is about to begin,
/// and commits them one by one. The lock goes to whoever is in line for it, so one of them comes between two holds. By then the
/// container has ended, and the process, which is the last one in it, hasn't been told. It goes on until that has come often
/// enough, in each of the two ways.
fn a_container_ends_as_a_process_forks(row: &mut Row<'_, '_, '_>) {
    for n in 0.. {
        let met = MET_IN_A_COMMIT.each_ref().map(|met| met.load(Relaxed));
        if n >= rounds() && met.iter().all(|met| *met >= MEETINGS) {
            shared().out[1].store(met[0].into(), Relaxed);
            shared().out[4].store(met[1].into(), Relaxed);
            break;
        }
        let arranged = n >= rounds();
        COMMITS_LATE.store(arranged, Relaxed);
        HAS_CHILDREN.store(false, Relaxed);
        ENDS_NOW.store(false, Relaxed);
        let first = launch_with(row, Kins::Crowd, n % 2);
        row.wait_for_turn(FIRST);
        turn().with(row.at, |turn, _| turn.0 = 0);
        let until = Cpu::now().0 + soon() * u64::from(n / 2 % 16) / 16;
        while Cpu::now().0 < until {
            spin_loop()
        }
        if arranged {
            spin_until_or("nobody has its children ready", || {
                HAS_CHILDREN.load(Acquire)
            })
        }
        let (how, others) = if n % 2 == 0 {
            ENDS_NOW.store(true, Release);
            first.container().end(row.at, Kill::OutOfMemory);
            (OUT_OF_MEMORY, How::OutOfMemory)
        } else {
            turn().with(row.at, |turn, _| turn.0 = LEAVERS);
            (WELL, How::Killed)
        };
        assert_eq!(empty(row, &first), how, "how the first one left");
        let forker = FORKER.load(Relaxed);
        assert_eq!(forker, others as u32, "why the one that forks has ended");
        turn().with(row.at, |turn, _| turn.0 = 0);
        round_done()
    }
}

/// The turn of a first process that leaves its crowd.
const LEAVERS: u32 = 4;
/// The turn of a program that sleeps as it loads.
const LOADER: u32 = 5;
/// What [`Kins::SetsAsItLoads`] gives its program. No other program gets such a number.
const GIVEN: u64 = 0x1234_5670;
/// How often a commit has refused though the parent was alive when it began, by who ended the container. The commit holds the
/// kernel's one lock, so nobody kills the parent meanwhile: the container had ended before.
static MET_IN_A_COMMIT: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
const MEETINGS: u32 = 8;
/// Whether the one that forks waits for the end before it commits, whether it has its children ready, and whether the end is
/// about to begin.
static COMMITS_LATE: AtomicBool = AtomicBool::new(false);
static HAS_CHILDREN: AtomicBool = AtomicBool::new(false);
static ENDS_NOW: AtomicBool = AtomicBool::new(false);
/// So many children it has ready. The end begins while it commits them, and one is hardly ever enough for that.
const READY: usize = 16;
/// So many of its children are there at most. It waits for the one before these, and that has gone by then on a machine that isn't busy. All that are ready
/// at once have a place twice over, so it doesn't wait between two of those.
const ALIVE: usize = 2 * READY;
/// Why the last process has ended that forked for ever.
static FORKER: AtomicU32 = AtomicU32::new(0);
/// How many children have gone that were never to run.
static GONE: AtomicU32 = AtomicU32::new(0);
/// How many children that sleep have left.
static LEFT: AtomicU32 = AtomicU32::new(0);
/// Whether somebody is to keep his CPU, and whether he has it.
static KEEPS: AtomicBool = AtomicBool::new(false);
static KEPT: AtomicBool = AtomicBool::new(false);
/// Who has run so far, a digit for each time.
static ORDER: AtomicU32 = AtomicU32::new(0);
const NOT_HEARD: &str = "a time has come, and the loop goes on without a look at the clock";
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
    /// The same as `Keeps`. Before that, as it loads, its role gives it a thread pointer and a vector register.
    SetsAsItLoads,
    /// These load `toy_keeps` too, and do something else at a call. This one is a parent once, in the middle.
    Forks,
    IsKilledAsItForks,
    KillsItsChild,
    GivesUp,
    HasNoMemory,
    /// Its child loads `toy_keeps` into a memory of its own.
    LaunchesInside,
    LeavesAChild,
    /// Has 40 children that sleep, and one that forks for ever.
    Crowd,
    ForksForEver,
    /// These are children, and do it at their first call.
    Sleeps,
    Leaves,
    /// It never gets that far.
    IsKilled,
}
impl Kins {
    fn read(payload: &[u8]) -> (Kins, u32) {
        let all = [
            Kins::KeepsItsCpu,
            Kins::First,
            Kins::Second,
            Kins::Third,
            Kins::Loops,
            Kins::Keeps,
            Kins::Changes,
            Kins::SetsAsItLoads,
            Kins::Forks,
            Kins::IsKilledAsItForks,
            Kins::KillsItsChild,
            Kins::GivesUp,
            Kins::HasNoMemory,
            Kins::LaunchesInside,
            Kins::LeavesAChild,
            Kins::Crowd,
        ];
        let mut payload = Cursor::new(payload);
        let (what, how) = (payload.take::<u32>(), payload.take::<u32>());
        let one = all.into_iter().find(|one| Some(*one as u32) == what);
        one.zip(how)
            .unwrap_or_else(|| panic!("no row launches {what:?}"))
    }
}

pub(super) struct Kin {
    threads: Pool<KinThread>,
    processes: Pool<KinProcess>,
    family: Locked<Family, FamilyL, Machine>,
}
/// A child is there before anybody else gets this lock.
struct Family {
    /// What a program had in its registers at its first call after a fork: the parent, or its copy, whichever came first.
    after: Option<<Cpu as Arch>::Regs>,
}
impl Law for Family {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Kin {
    pub(super) fn new() -> Kin {
        Kin {
            threads: Pool::new::<Machine>(),
            processes: Pool::new::<Machine>(),
            family: Locked::new(Family { after: None }),
        }
    }
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        thread: KinThread,
    ) -> Result<Roles<Machine>, TakeError> {
        let process = KinProcess { does: thread.does };
        let process = Ref::new(at, &self.processes, process)?;
        let thread = Ref::new(at, &self.threads, thread)?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<Machine>),
            thread: as_dyn!(thread, dyn ThreadRole<Machine>),
        })
    }
    fn takes_turns(&self, cx: &mut Cx<'_, Machine>, number: u32) {
        for _ in 0..3 {
            ORDER.store(ORDER.load(Relaxed) * 10 + number, Relaxed);
            cx.give_way()
        }
    }
    /// Each time it drops an object, which goes at the next drain point. The second time a clock still has that one, and its
    /// time has come. Until then nobody waits for this CPU: a change of threads would be a drain point too, and a look at the
    /// clock. The third time the first thread does, and kills us. Then another time comes only as the process ends.
    fn loops(&self, cx: &mut Cx<'_, Machine>) {
        for time in 0..3 {
            if time == 2 {
                turn().with(&mut cx.at, |turn, _| turn.0 = FIRST)
            }
            RANG.store(time != 1, Relaxed);
            let bell = new_bell(&mut cx.at, bells(), false);
            if time == 1 {
                ring_at(&mut cx.at, &bell, Machine::clock(), Cpu::now())
            }
            drop(bell);
            let killed = cx.breathe().is_err();
            assert!(RANG.load(Relaxed), "{NOT_HEARD}");
            assert_eq!(
                bells().live(),
                0,
                "what the loop has dropped is still there"
            );
            if killed {
                let bell = new_bell(&mut cx.at, bells(), false);
                RANG.store(false, Relaxed);
                return ring_at(&mut cx.at, &bell, Machine::clock(), Cpu::now());
            }
            let goes_on = IS_KILLED.load(Relaxed);
            assert!(!goes_on, "the loop of a killed program goes on")
        }
        panic!("nobody else has had this CPU")
    }
}
impl Named for Kin {
    const NAME: PersonalityName = KIN;
}
impl Personality<Machine> for Kin {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Machine>,
    ) -> Result<Roles<Machine>, StartError> {
        let (does, how) = Kins::read(&what.payload);
        let calls = AtomicU32::new(0);
        let kin = self;
        Ok(self.roles(
            at,
            KinThread {
                kin,
                does,
                how,
                calls,
            },
        )?)
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        Ok(())
    }
}

struct KinThread {
    kin: &'static Kin,
    does: Kins,
    how: u32,
    /// How many calls it has made. A copy goes on counting.
    calls: AtomicU32,
}
impl KinThread {
    /// `toy_keeps` puts the answer of its first call into both registers and on its stack, and looks for it after the
    /// second.
    fn answers(&self, cx: &mut Cx<'_, Machine>) {
        let calls = self.calls.fetch_add(1, Relaxed);
        let number = u64::from(calls / 2) << 32 | 0x5a5a;
        if self.does == Kins::SetsAsItLoads && calls == 0 {
            // The program hasn't touched either of them yet.
            cx.extra(|extra| {
                let found = [*thread_pointer(extra), a_vector(extra)];
                assert_eq!(
                    found, [GIVEN; 2],
                    "a program begins without what its load has set"
                )
            })
        }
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
        if self.does == Kins::Forks && calls == 101 {
            self.forks(cx, number)
        }
        if self.does == Kins::Forks && calls == 102 {
            self.compares(cx)
        }
        cx.regs().answer(number)
    }
    fn sets_as_it_loads(&self, cx: &mut Cx<'_, Machine>) -> Result<(), StartError> {
        load_code(cx, toy!("toy_keeps"))?;
        cx.extra(|extra| {
            *thread_pointer(extra) = GIVEN;
            set_a_vector(extra, GIVEN)
        });
        turn().with(&mut cx.at, |turn, _| turn.0 = FIRST);
        let ours = turn().wait(&mut cx.at, &cx.me, LOADER, Until::default());
        ours.expect("nobody kills it");
        Ok(())
    }
    /// The child does all that its parent would have done next.
    fn forks(&self, cx: &mut Cx<'_, Machine>, number: u64) {
        let ready = self.fork(cx, Kins::Forks, |regs| regs.answer(number));
        let child = self.commit(cx, ready).expect("nobody kills it");
        // On this CPU the child gets what we leave there, unless it brings its own.
        let mut ours = Default::default();
        cx.extra(|extra| ours = mem::take(extra));
        cx.give_way();
        cx.extra(|extra| *extra = ours);
        let end = child.closed(&mut cx.at, &cx.me, Until::default());
        assert_eq!(end.ok(), Some(WELL), "how the copy left")
    }
    /// Parent and child have done the same since the fork.
    fn compares(&self, cx: &mut Cx<'_, Machine>) {
        let ours = cx.regs().clone();
        let theirs = self.kin.family.with(&mut cx.at, |family, _| {
            let theirs = family.after.take();
            if theirs.is_none() {
                family.after = Some(ours.clone())
            }
            theirs
        });
        if let Some(theirs) = theirs {
            assert_eq!(ours, theirs, "the registers of a parent and its copy")
        }
    }
    fn fork<'a>(
        &self,
        cx: &mut Cx<'a, Machine>,
        does: Kins,
        change: impl FnOnce(&mut <Cpu as Arch>::Regs),
    ) -> Result<ForkReady<'a, Machine>, NoFork> {
        let calls = AtomicU32::new(self.calls.load(Relaxed));
        let (kin, how) = (self.kin, self.how);
        let child = KinThread {
            kin,
            does,
            how,
            calls,
        };
        let child = self.kin.roles(&mut cx.at, child)?;
        cx.fork(child, |_| Goes::Too, change)
    }
    fn commit(
        &self,
        cx: &mut Cx<'_, Machine>,
        ready: Result<ForkReady<'_, Machine>, NoFork>,
    ) -> Result<Ref<Process<Machine>>, Killed> {
        let ready = ready.map_err(|why| match why {
            NoFork::Killed(why) => why,
            NoFork::NoMemory => panic!("no memory for a child"),
            NoFork::TooMany => unreachable!("there is no limit"),
        })?;
        self.kin.family.with(&mut cx.at, |_, at| {
            let forked = ready.commit(at, |_| Ok::<_, Killed>(()))?;
            Ok(forked.process)
        })
    }
    fn is_killed_as_it_forks(&self, cx: &mut Cx<'_, Machine>) {
        let us = cx.process();
        let kill_if = |at: &mut At<'_, Drain>, when| {
            if self.how == when {
                us.end(at, Kill::Asked)
            }
        };
        kill_if(&mut cx.at.lend(), 0);
        let ready = match self.fork(cx, Kins::Sleeps, |_| {}) {
            Ok(ready) => ready,
            Err(NoFork::Killed(_)) => return assert_eq!(self.how, 0, "nobody has killed it yet"),
            Err(NoFork::NoMemory) => panic!("no memory for a child"),
            Err(NoFork::TooMany) => unreachable!("there is no limit"),
        };
        kill_if(&mut cx.at.lend(), 1);
        let made = self.kin.family.with(&mut cx.at, |_, at| {
            ready.commit(at, |at| {
                if self.how == 2 {
                    us.end(at, Kill::Asked)
                }
                Ok::<_, Killed>(())
            })
        });
        assert_eq!(made.is_ok(), self.how == 3, "it has a child");
        kill_if(&mut cx.at.lend(), 3)
    }
    /// The page tables of a copy are empty. So if it took one step, that would be a page fault.
    fn kills_its_child(&self, cx: &mut Cx<'_, Machine>) {
        let faults = total(Count::Fault);
        let ready = self.fork(cx, Kins::IsKilled, |_| {});
        let ready = ready.expect("nobody kills the parent");
        let child = self.kin.family.with(&mut cx.at, |_, at| {
            let forked = ready.commit(at, |_| Ok::<_, Killed>(())).expect("as above");
            if self.how == 0 {
                forked.process.end(at, Kill::Asked)
            }
            forked.process
        });
        child.end(&mut cx.at, Kill::Asked);
        let end = child.closed(&mut cx.at, &cx.me, Until::default());
        assert_eq!(end.ok(), Some(KILLED), "how the child left");
        let steps = total(Count::Fault) - faults;
        assert_eq!(steps, 0, "a killed child runs its program");
        cx.end_process(WELL)
    }
    /// Once, at its second call, when its registers have the first number. After that it goes on, and sees whether it has them still.
    fn launches_inside(&self, cx: &mut Cx<'_, Machine>) {
        if self.calls.load(Relaxed) == 1 {
            let child = KinThread {
                kin: self.kin,
                does: Kins::Keeps,
                how: 0,
                calls: AtomicU32::new(0),
            };
            let roles = self.kin.roles(&mut cx.at, child).expect("there is memory");
            let what = Bytes::new(&mut cx.at, &[]).expect("there is memory");
            let what = Description::of(cx, what).expect("there is memory");
            let ready = cx.launch_inside(roles, what);
            let child = self.commit(cx, ready).expect("nobody kills it");
            let loaded = child.loaded_or_gone(&mut cx.at, &cx.me, Until::default());
            assert_eq!(loaded.ok(), Some(Ok(())), "how the child loaded");
            let end = child.closed(&mut cx.at, &cx.me, Until::default());
            assert_eq!(end.ok(), Some(WELL), "how the child left")
        }
        self.answers(cx)
    }
    fn gives_up(&self, cx: &mut Cx<'_, Machine>) {
        let ready = self.fork(cx, Kins::IsKilled, |_| {});
        let ready = ready.expect("nobody kills the parent");
        match self.how {
            0 => drop(ready),
            1 => self.kin.family.with(&mut cx.at, |_, _| drop(ready)),
            // It would run once this lock is open.
            2 => self.kin.family.with(&mut cx.at, |_, at| {
                let made = ready.commit(at, |_| Err(None::<Killed>));
                assert!(matches!(made, Err(None)), "the family refuses")
            }),
            _ => {
                let until = Until {
                    deadline: Some(Ticks(Cpu::now().0 + soon())),
                    accept: Alerts::NONE,
                };
                let nobody = turn().wait(&mut cx.at, &cx.me, NOBODYS, until);
                assert!(matches!(nobody, Err(Ended::TimedOut)));
                drop(ready)
            }
        }
        cx.breathe().expect("nobody kills the parent");
        let gone = GONE.swap(0, Relaxed);
        assert_eq!(gone, 1, "the child that nobody committed has gone");
        cx.end_process(WELL)
    }
    fn has_no_memory(&self, cx: &mut Cx<'_, Machine>) {
        let mut all = Hoard::<Machine>::new(&mut cx.at, record().ram_len);
        // First without frames. There are enough pieces of the heap, and no stack.
        let mut frames = 0;
        all.leave(&mut cx.at, Free::Apart(frames), Some(0), None);
        while self.fork_or_fail(cx).is_some() {
            frames += 1;
            all.leave(&mut cx.at, Free::Apart(frames), Some(0), None)
        }
        // Then without pieces, of any size. One that is missing isn't missed if there is a frame to cut.
        let mut places = 0_u64;
        for frames in 0..=frames {
            for size in 0..SIZES {
                for few in 0..ENOUGH {
                    all.leave(&mut cx.at, Free::Apart(frames), Some(1), Some((size, few)));
                    let Some(place) = self.fork_or_fail(cx) else {
                        break;
                    };
                    places |= 1 << place
                }
            }
        }
        shared().out[1].store(places.count_ones().into(), Relaxed);
        assert_eq!(
            places.count_ones(),
            places.trailing_ones(),
            "a fork has failed at these places: {places:b}"
        );
        all.give_back(&mut cx.at);
        cx.end_process(WELL)
    }
    /// If it fails, says at which place: how much the fork had got by then.
    fn fork_or_fail(&self, cx: &mut Cx<'_, Machine>) -> Option<u64> {
        let got = || total(Count::PieceOut) + total(Count::FrameOut);
        let before = got();
        match self.fork(cx, Kins::IsKilled, |_| {}) {
            Ok(ready) => {
                drop(ready);
                None
            }
            Err(NoFork::NoMemory) => Some(got() - before),
            Err(NoFork::TooMany) => unreachable!("there is no limit"),
            Err(NoFork::Killed(_)) => panic!("nobody kills the parent"),
        }
    }
    fn has_a_crowd(&self, cx: &mut Cx<'_, Machine>) {
        for _ in 0..40 {
            let child = self.fork(cx, Kins::Sleeps, |_| {});
            self.commit(cx, child).expect("nobody kills it yet");
        }
        let last = self.fork(cx, Kins::ForksForEver, |_| {});
        self.commit(cx, last).expect("nobody kills it yet");
        if self.how == 0 {
            return self.sleeps(cx);
        }
        let told = turn().wait(&mut cx.at, &cx.me, LEAVERS, Until::default());
        told.expect("nobody kills it");
        cx.end_process(WELL)
    }
    fn forks_for_ever(&self, cx: &mut Cx<'_, Machine>) {
        turn().with(&mut cx.at, |turn, _| turn.0 = FIRST);
        let too_late = too_late();
        // Its last children. If the other CPU stands still for long, nobody there lets them go, and they would take all the memory.
        let (mut alive, mut next) = ([const { None }; ALIVE], 0);
        loop {
            let late = COMMITS_LATE.load(Relaxed);
            let mut all = [const { None }; READY];
            for ready in all.iter_mut().take(if late { READY } else { 1 }) {
                *ready = match self.fork(cx, Kins::Leaves, |_| {}) {
                    Ok(ready) => Some(ready),
                    Err(NoFork::Killed(_)) => return,
                    Err(NoFork::NoMemory) => panic!("no memory for a child"),
                    Err(NoFork::TooMany) => unreachable!("there is no limit"),
                }
            }
            if late {
                HAS_CHILDREN.store(true, Release);
                spin_until_or("the container never ends", || ENDS_NOW.load(Acquire))
            }
            for ready in all.into_iter().flatten() {
                let mut lived = false;
                let word = cx.me.word();
                let made = self.kin.family.with(&mut cx.at, |_, at| {
                    ready.commit(at, |_| {
                        lived = word.alive().is_ok();
                        Ok::<_, Killed>(())
                    })
                });
                if made.is_err() && lived {
                    MET_IN_A_COMMIT[self.how as usize].fetch_add(1, Relaxed);
                }
                let Ok(made) = made else { return };
                // Not under that lock, and it hears its own end there.
                let before: Option<Ref<Process<Machine>>> = alive[next].replace(made.process);
                next = (next + 1) % ALIVE;
                if let Some(child) = before
                    && child.closed(&mut cx.at, &cx.me, Until::default()).is_err()
                {
                    return;
                }
            }
            // Not between two of them: somebody else may get the CPU then, and the end goes by meanwhile.
            if cx.breathe().is_err() {
                return;
            }
            assert!(Cpu::now() < too_late, "nobody has killed it")
        }
    }
    fn sleeps(&self, cx: &mut Cx<'_, Machine>) {
        let killed = turn().wait(&mut cx.at, &cx.me, NOBODYS, Until::default());
        assert!(matches!(killed, Err(Ended::Killed(_))), "it isn't its turn")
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
/// The one that `toy_keeps` looks at.
#[cfg(target_arch = "x86_64")]
fn a_vector(extra: &<Cpu as Arch>::Extra) -> u64 {
    extra.vectors().xmm[15][0]
}
#[cfg(target_arch = "aarch64")]
fn a_vector(extra: &<Cpu as Arch>::Extra) -> u64 {
    extra.vectors[15] as u64
}
#[cfg(target_arch = "x86_64")]
fn set_a_vector(extra: &mut <Cpu as Arch>::Extra, to: u64) {
    // The CPU takes these registers from the picture only if it says that they are in it.
    const SSE: u64 = 1 << 1;
    extra.set_vectors_with(|all| {
        all.xmm[15][0] = to;
        all.xstate_bv |= SSE
    })
}
#[cfg(target_arch = "aarch64")]
fn set_a_vector(extra: &mut <Cpu as Arch>::Extra, to: u64) {
    extra.vectors[15] = to.into()
}
impl Pooled for KinThread {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        if self.does == Kins::IsKilled {
            GONE.fetch_add(1, Relaxed);
        }
    }
}
impl ThreadRole<Machine> for KinThread {
    /// A program that has done all it does here says that it never loaded.
    fn load(&self, cx: &mut Cx<'_, Machine>, _: &Bytes<Machine>) -> Result<(), StartError> {
        match self.does {
            Kins::KeepsItsCpu => {
                keeps_no_memory(cx);
                KEPT.store(true, Release);
                spin_until(|| !KEEPS.load(Relaxed))
            }
            Kins::First => self.kin.takes_turns(cx, 1),
            Kins::Second => self.kin.takes_turns(cx, 2),
            Kins::Third => self.kin.takes_turns(cx, 3),
            Kins::Loops => self.kin.loops(cx),
            Kins::SetsAsItLoads => return self.sets_as_it_loads(cx),
            Kins::Keeps
            | Kins::Changes
            | Kins::Forks
            | Kins::IsKilledAsItForks
            | Kins::KillsItsChild
            | Kins::GivesUp
            | Kins::HasNoMemory
            | Kins::LaunchesInside
            | Kins::LeavesAChild
            | Kins::Crowd => return load_code(cx, toy!("toy_keeps")),
            Kins::ForksForEver | Kins::Sleeps | Kins::Leaves | Kins::IsKilled => {
                unreachable!("they are children, and nobody launches one")
            }
        }
        Err(StartError::BadProgram)
    }
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        match cx.regs().call() {
            [PASS, ..] => match self.does {
                Kins::IsKilledAsItForks => self.is_killed_as_it_forks(cx),
                Kins::KillsItsChild => self.kills_its_child(cx),
                Kins::GivesUp => self.gives_up(cx),
                Kins::HasNoMemory => self.has_no_memory(cx),
                Kins::LaunchesInside => self.launches_inside(cx),
                Kins::LeavesAChild => {
                    let child = self.fork(cx, Kins::Sleeps, |_| {});
                    let child = self.commit(cx, child).expect("nobody kills it");
                    let loaded = child.loaded(&mut cx.at, &cx.me, Until::default());
                    assert_eq!(loaded.ok(), Some(Ok(())), "a copy has its program");
                    cx.end_process(WELL)
                }
                Kins::Crowd => self.has_a_crowd(cx),
                Kins::ForksForEver => self.forks_for_ever(cx),
                Kins::Sleeps => self.sleeps(cx),
                Kins::Leaves => cx.end_process(WELL),
                Kins::IsKilled => panic!("a killed child runs its program"),
                Kins::Keeps | Kins::Changes | Kins::SetsAsItLoads | Kins::Forks => self.answers(cx),
                Kins::KeepsItsCpu | Kins::First | Kins::Second | Kins::Third | Kins::Loops => {
                    unreachable!("they do all they do as they load")
                }
            },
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
    fn ending(&self, _: &mut Exiting<'_, Machine>) {
        if self.does == Kins::Crowd {
            ENDS_NOW.store(true, Release)
        }
    }
}
struct KinProcess {
    does: Kins,
}
impl Pooled for KinProcess {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ProcessRole<Machine> for KinProcess {
    /// A child that sleeps needs a while for this. Whoever doesn't wait for it is earlier.
    fn ending(&self, last: &mut LastOut<'_, Machine>, end: End) {
        if self.does == Kins::Loops {
            last.pauses();
            assert!(RANG.load(Relaxed), "{NOT_HEARD}")
        }
        if self.does == Kins::ForksForEver {
            FORKER.store(end.how as u32, Relaxed)
        }
        if self.does == Kins::Sleeps {
            let until = Cpu::now().0 + soon();
            while test() == "a_container_ends_with_its_first_process" && Cpu::now().0 < until {
                spin_loop()
            }
            LEFT.fetch_add(1, Relaxed);
        }
    }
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
