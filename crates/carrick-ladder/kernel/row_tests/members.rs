//! The rows of a process with several threads, in the personality of `exec.rs`. As in the files beside this one, the machine's
//! first thread runs each.
//!
//! All threads of a process run `toy_keeps` with one stack. That does no harm, because each does all it does in its first call, and
//! the one that needs two has the stack to itself by then.
use super::*;
use carrick_kernel::SiblingReady;
use carrick_ladder::{
    hoard::{ENOUGH, Free, Hoard, SIZES},
    toy::{EXIT, PASS, ToyRegs},
};
use carrick_mem::{Goes, Space};
use carrick_sync::{FamilyL, Killed, Prompt};

/// Runs the row, if it's one of these.
pub(super) fn row(row: &mut Row<'_, '_, '_>, test: &str) -> bool {
    match test {
        "a_new_thread_has_what_its_maker_gives_it" => {
            for _ in 0..rounds() {
                let process = launch(row, Crews::GivesANumber, 0);
                assert_eq!(row.end_of(&process), WELL, "how the last one left");
                round_done()
            }
        }
        "the_last_thread_says_how_its_process_has_ended" => {
            the_last_thread_says_how_its_process_has_ended(row)
        }
        "a_kill_comes_after_the_last_farewell" => a_kill_comes_after_the_last_farewell(row),
        "each_thread_hears_of_an_end" => each_thread_hears_of_an_end(row),
        "a_container_ends_in_small_holds" => a_container_ends_in_small_holds(row),
        "a_thread_is_alone_and_makes_others_again" => a_thread_is_alone_and_makes_others_again(row),
        "sleepers_hear_that_one_wants_to_be_alone" => {
            for _ in 0..rounds() {
                let process = launch(row, Crews::IsAloneAmongSleepers, 0);
                assert_eq!(row.end_of(&process), WELL, "how the last one left");
                round_done()
            }
        }
        "one_who_goes_late_keeps_one_waiting_who_wants_to_be_alone" => {
            one_who_goes_late_keeps_one_waiting_who_wants_to_be_alone(row)
        }
        "an_abandoned_thread_leaves_nothing" => {
            for n in 0..rounds() {
                let process = launch(row, Crews::GivesUp, n % 4);
                assert_eq!(row.end_of(&process), WELL, "how the maker left");
                round_done()
            }
        }
        "a_thread_without_memory_leaves_nothing" => {
            let process = launch(row, Crews::HasNoMemory, 0);
            assert_eq!(row.end_of(&process), WELL, "how the maker left");
            round_done()
        }
        _ => return false,
    }
    true
}
/// `how` is for those that do more than one thing.
fn launch(row: &mut Row<'_, '_, '_>, does: Crews, how: u32) -> Ref<Process<Machine>> {
    ARE_THERE.store(0, Relaxed);
    let new = row.try_to_launch(exec::EXEC, bytes_of(&[does as u32, how]));
    new.unwrap_or_else(|why| panic!("no {does:?}: {why:?}"))
}

/// A thread has heard that it has to go, and something that no kill ends keeps it, as a change on the host would. All CPUs are idle
/// meanwhile, and the idle check finds nothing wrong: the one that wants to be alone waits rightly. The late one gets its turn only after such a look.
fn one_who_goes_late_keeps_one_waiting_who_wants_to_be_alone(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        row.give_turn_to(NOBODYS);
        let process = launch(row, Crews::IsAloneBesideALateOne, 0);
        while !IS_LATE.load(Acquire) {
            row.sleep_until(Ticks(Cpu::now().0 + soon()))
        }
        let before = LOOKS.load(Relaxed);
        while LOOKS.load(Relaxed) == before {
            row.sleep_until(Ticks(Cpu::now().0 + soon()))
        }
        assert!(
            !IS_ALONE.load(Acquire),
            "one is alone, and another is there"
        );
        row.give_turn_to(LATE);
        assert_eq!(row.end_of(&process), WELL, "how the last one left");
        IS_LATE.store(false, Relaxed);
        IS_ALONE.store(false, Relaxed);
        round_done()
    }
}
/// Whether somebody has heard that it has to go, and waits for its turn.
static IS_LATE: AtomicBool = AtomicBool::new(false);
static IS_ALONE: AtomicBool = AtomicBool::new(false);
/// How often the idle check has looked at a process of these.
static LOOKS: AtomicU32 = AtomicU32::new(0);
/// Whose turn it is when the late one may go.
const LATE: u32 = NOBODYS + 2;
/// The machine's first thread gives [`LATE`] its turn.
impl Prompt for Turn {}

const THREE: End = End {
    how: How::Exited,
    code: 3,
};
const FIVE: End = End {
    how: How::Exited,
    code: 5,
};
/// The first thread goes with 3, and the other one with 5. The one that is to be the last waits until the other one's stack is back, or
/// only until it hears that one's farewell. Then the other one stays until the last one's stack is back, so the last to go isn't the last
/// to be there.
fn the_last_thread_says_how_its_process_has_ended(row: &mut Row<'_, '_, '_>) {
    for n in 0..rounds() {
        // Whoever had a program before may still be on its stack, and that would look like one of ours.
        row.wait_for_stacks(OURS);
        let order = Order {
            first_goes_first: n % 2 == 0,
            at_the_farewell: n % 4 >= 2,
        };
        let process = launch(row, Crews::Two, order.into());
        let how = if order.first_goes_first { FIVE } else { THREE };
        assert_eq!(row.end_of(&process), how, "how the last one left");
        round_done()
    }
}
/// How two threads leave.
#[derive(Clone, Copy)]
struct Order {
    first_goes_first: bool,
    /// The second one to go hears the farewell of the other one, and goes at once.
    at_the_farewell: bool,
}
impl From<Order> for u32 {
    fn from(order: Order) -> u32 {
        u32::from(order.first_goes_first) | u32::from(order.at_the_farewell) << 1
    }
}
impl From<u32> for Order {
    fn from(how: u32) -> Order {
        Order {
            first_goes_first: how & 1 != 0,
            at_the_farewell: how & 2 != 0,
        }
    }
}
/// The only thread goes by itself. Somebody hears its farewell and kills the process, and only then the thread leaves.
fn a_kill_comes_after_the_last_farewell(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        let process = launch(row, Crews::IsKilledLate, 0);
        row.wait_for_turn(FIRST);
        process.end(row.at, Kill::Asked);
        ARE_THERE.store(1, Release);
        assert_eq!(row.end_of(&process), THREE, "it had ended before that");
        row.give_turn_to(NOBODYS);
        round_done()
    }
}

/// So many threads a process has beside its first. An end tells 16 in one hold, so it takes three rounds until all of them have heard.
const MANY: u32 = 40;
/// Some of them sleep, some are busy in the kernel, and some haven't begun. The last one that came ends the process, or we do, or its
/// whole container ends.
fn each_thread_hears_of_an_end(row: &mut Row<'_, '_, '_>) {
    for n in 0..rounds() {
        let who = n % 3;
        let process = launch(row, Crews::HasACrew, who);
        let how = match who {
            0 => SEVEN,
            1 => {
                row.wait_for_turn(FIRST);
                process.end(row.at, Kill::Asked);
                KILLED
            }
            _ => {
                row.wait_for_turn(FIRST);
                process.container().end(row.at, Kill::Asked);
                KILLED
            }
        };
        assert_eq!(row.end_of(&process), how, "how the process ended");
        row.give_turn_to(NOBODYS);
        round_done()
    }
}
/// Four processes with 16 threads each, which all sleep. The kernel itself looks how many it tells in one hold.
fn a_container_ends_in_small_holds(row: &mut Row<'_, '_, '_>) {
    for _ in 0..rounds() {
        let first = launch(row, Crews::ForksThree, 0);
        row.wait_for_turn(FIRST);
        first.container().end(row.at, Kill::Asked);
        let end = first.container().empty(row.at, row.me, Until::default());
        assert_eq!(end.expect("nobody kills the first thread"), KILLED);
        row.give_turn_to(NOBODYS);
        round_done()
    }
}
/// It has a crew, is alone, becomes another program, and has a crew again. In the end somebody else ends all of them, or it's alone once
/// more and sleeps by then.
fn a_thread_is_alone_and_makes_others_again(row: &mut Row<'_, '_, '_>) {
    for n in 0..rounds() {
        let process = launch(row, Crews::IsAlone, n % 2);
        row.wait_for_turn(FIRST);
        process.end(row.at, Kill::Asked);
        assert_eq!(row.end_of(&process), KILLED, "how the process ended");
        row.give_turn_to(NOBODYS);
        round_done()
    }
}

/// How many threads of a crew have come, and are in the middle of what they do.
static ARE_THERE: AtomicU32 = AtomicU32::new(0);
/// How many threads have gone that were never to run.
static GONE: AtomicU32 = AtomicU32::new(0);

/// What a thread of these rows does, in its first call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Crews {
    /// The numbers below are for the rows of `exec.rs`.
    GivesANumber = 100,
    Two,
    IsKilledLate,
    HasACrew,
    ForksThree,
    IsAlone,
    IsAloneAmongSleepers,
    IsAloneBesideALateOne,
    GivesUp,
    HasNoMemory,
    /// These are never the first of a launch. This one looks for its number.
    HasANumber,
    Second,
    Sleeps,
    /// Until it has to go, and then until it is its turn, [`LATE`].
    GoesLate,
    /// In the kernel, until it has to go.
    Computes,
    LeavesAtOnce,
    EndsAll,
    /// It never gets that far.
    IsNeverThere,
}
impl Crews {
    fn read(payload: &[u8]) -> Option<(Crews, u32)> {
        let all = [
            Crews::GivesANumber,
            Crews::Two,
            Crews::IsKilledLate,
            Crews::HasACrew,
            Crews::ForksThree,
            Crews::IsAlone,
            Crews::IsAloneAmongSleepers,
            Crews::IsAloneBesideALateOne,
            Crews::GivesUp,
            Crews::HasNoMemory,
        ];
        let mut payload = Cursor::new(payload);
        let (what, how) = (payload.take::<u32>(), payload.take::<u32>());
        let one = all.into_iter().find(|one| Some(*one as u32) == what);
        one.zip(how)
    }
}

pub(super) struct Crew {
    threads: Pool<CrewThread>,
    processes: Pool<CrewProcess>,
    family: Locked<Family, FamilyL, Machine>,
}
/// Whoever comes is there before anybody else gets this lock.
struct Family;
impl Law for Family {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Crew {
    pub(super) fn new() -> Crew {
        Crew {
            threads: Pool::new::<Machine>(),
            processes: Pool::new::<Machine>(),
            family: Locked::new(Family),
        }
    }
    /// `None` if it's a payload for somebody else.
    pub(super) fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        payload: &[u8],
    ) -> Option<Result<Roles<Machine>, TakeError>> {
        let (does, how) = Crews::read(payload)?;
        Some(self.roles(at, does, how))
    }
    fn thread(
        &'static self,
        at: &mut At<'_, Top>,
        does: Crews,
        how: u32,
    ) -> Result<Ref<dyn ThreadRole<Machine>>, TakeError> {
        let crew = self;
        let thread = Ref::new(
            at,
            &self.threads,
            CrewThread {
                crew,
                does,
                how,
                calls: AtomicU32::new(0),
            },
        )?;
        Ok(as_dyn!(thread, dyn ThreadRole<Machine>))
    }
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        does: Crews,
        how: u32,
    ) -> Result<Roles<Machine>, TakeError> {
        let process = Ref::new(at, &self.processes, CrewProcess)?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<Machine>),
            thread: self.thread(at, does, how)?,
        })
    }
}
struct CrewThread {
    crew: &'static Crew,
    does: Crews,
    how: u32,
    calls: AtomicU32,
}
/// What the maker has in its thread pointer, and what it gives the new one.
const THREAD_POINTERS: [u64; 2] = [0x1234_5000, 0x5678_9000];
impl CrewThread {
    fn sibling<'a>(
        &self,
        cx: &mut Cx<'a, Machine>,
        does: Crews,
    ) -> Result<SiblingReady<'a, Machine>, TakeError> {
        let role = self.crew.thread(&mut cx.at, does, self.how)?;
        cx.sibling(role, |_, extra| *thread_pointer(extra) = THREAD_POINTERS[1])
    }
    fn commit(
        &self,
        cx: &mut Cx<'_, Machine>,
        ready: SiblingReady<'_, Machine>,
    ) -> Result<Ref<Thread<Machine>>, Killed> {
        let family = &self.crew.family;
        family.with(&mut cx.at, |_, at| ready.commit(at, |_| Ok(())))
    }
    fn adds(&self, cx: &mut Cx<'_, Machine>, does: Crews) {
        let ready = self.sibling(cx, does).expect("memory for a thread");
        drop(self.commit(cx, ready).expect("nobody ends it yet"))
    }
    /// Those that sleep or compute are there when this returns, and the others may have yet to begin.
    fn adds_many(&self, cx: &mut Cx<'_, Machine>) {
        ARE_THERE.store(0, Relaxed);
        for n in 0..MANY {
            let does = match n % 4 {
                0 | 1 => Crews::Sleeps,
                2 => Crews::Computes,
                _ => Crews::LeavesAtOnce,
            };
            self.adds(cx, does)
        }
        while ARE_THERE.load(Acquire) < MANY / 4 * 3 {
            cx.breathe().expect("nobody ends it yet")
        }
        (0..MANY).for_each(|_| self.adds(cx, Crews::Sleeps))
    }
    /// The program makes the answer of its first call its thread pointer. After its second it leaves that alone, and so does the new
    /// thread, which goes on there.
    fn gives_a_number(&self, cx: &mut Cx<'_, Machine>) {
        let [ours, _] = THREAD_POINTERS;
        if self.calls.fetch_add(1, Relaxed) == 0 {
            return cx.regs().answer(ours);
        }
        self.adds(cx, Crews::HasANumber);
        while ARE_THERE.load(Acquire) == 0 {
            cx.breathe().expect("nobody ends it")
        }
        cx.extra(|extra| {
            let kept = *thread_pointer(extra);
            assert_eq!(kept, ours, "a thread's maker has its thread pointer")
        });
        cx.end_thread(WELL)
    }
    /// The stacks are those of the machine's first thread, and of this one.
    fn is_the_last(&self) {
        while left(Count::StackOut, Count::StackBack) > OURS + 1 {
            spin_loop()
        }
    }
    /// One of [`Crews::Two`].
    fn goes_in_turn(&self, cx: &mut Cx<'_, Machine>, is_the_first: bool, own: End) {
        let order = Order::from(self.how);
        if is_the_first != order.first_goes_first {
            if order.at_the_farewell {
                while ARE_THERE.load(Acquire) == 0 {
                    cx.breathe().expect("nobody ends it")
                }
            } else {
                self.is_the_last()
            }
        }
        cx.end_thread(own)
    }
    /// The first of the two to go is heard here, and stays until the other one has gone.
    fn says_farewell(&self) {
        let order = Order::from(self.how);
        if (self.does == Crews::Two) == order.first_goes_first && order.at_the_farewell {
            ARE_THERE.store(1, Release);
            self.is_the_last()
        }
    }
    fn is_alone(&self, cx: &mut Cx<'_, Machine>) {
        self.adds_many(cx);
        let new = Space::new(&mut cx.at).expect("memory for a space");
        let sole = cx.narrow().expect("nobody ends it");
        let stay = ARE_THERE.load(Acquire);
        assert_eq!(stay, 0, "a thread is alone, and others are still there");
        let old = cx.commit_space(&sole, new);
        match load_code(cx, toy!("toy_keeps")) {
            Ok(()) => {}
            Err(why) => panic!("no program: {why:?}"),
        }
        cx.reopen(sole);
        old.release(&mut cx.at);
        if self.how == 0 {
            self.adds_many(cx)
        }
        turn().with(&mut cx.at, |turn, _| turn.0 = FIRST);
        self.sleeps(cx)
    }
    /// All others sleep, and no other CPU has anything to do. So if nobody told them, the idle check would come, and has to say so.
    fn is_alone_among_sleepers(&self, cx: &mut Cx<'_, Machine>) {
        ARE_THERE.store(0, Relaxed);
        (0..MANY).for_each(|_| self.adds(cx, Crews::Sleeps));
        while ARE_THERE.load(Acquire) < MANY {
            cx.breathe().expect("nobody ends it")
        }
        let sole = cx.narrow().expect("nobody ends it");
        let stay = ARE_THERE.load(Acquire);
        assert_eq!(stay, 0, "a thread is alone, and others are still there");
        cx.reopen(sole);
        cx.end_thread(WELL)
    }
    fn is_alone_beside_a_late_one(&self, cx: &mut Cx<'_, Machine>) {
        self.adds(cx, Crews::GoesLate);
        while ARE_THERE.load(Acquire) == 0 {
            cx.breathe().expect("nobody ends it")
        }
        let sole = cx.narrow().expect("nobody ends it");
        IS_ALONE.store(true, Release);
        cx.reopen(sole);
        cx.end_thread(WELL)
    }
    fn gives_up(&self, cx: &mut Cx<'_, Machine>) {
        let ready = self.sibling(cx, Crews::IsNeverThere);
        let ready = ready.expect("memory for a thread");
        let family = &self.crew.family;
        match self.how {
            0 => drop(ready),
            1 => family.with(&mut cx.at, |_, _| drop(ready)),
            // It would run once this lock is open.
            2 => family.with(&mut cx.at, |_, at| {
                let made = ready.commit(at, |_| Err(None::<Killed>));
                assert!(matches!(made, Err(None)), "the family refuses")
            }),
            // Every CPU is idle meanwhile, and the idle check looks at it.
            _ => {
                sleep_until(&mut cx.at, &cx.me, Ticks(Cpu::now().0 + soon()));
                drop(ready)
            }
        }
        cx.breathe().expect("nobody ends it");
        let gone = GONE.swap(0, Relaxed);
        assert_eq!(gone, 1, "the thread that nobody committed has gone");
        cx.end_thread(WELL)
    }
    /// As a fork does it in `family.rs`.
    fn has_no_memory(&self, cx: &mut Cx<'_, Machine>) {
        let mut all = Hoard::<Machine>::new(&mut cx.at, record().ram_len);
        let mut frames = 0;
        all.leave(&mut cx.at, Free::Apart(frames), Some(0), None);
        while self.sibling_or_fail(cx).is_some() {
            frames += 1;
            all.leave(&mut cx.at, Free::Apart(frames), Some(0), None)
        }
        let mut places = 0_u64;
        for frames in 0..=frames {
            for size in 0..SIZES {
                for few in 0..ENOUGH {
                    all.leave(&mut cx.at, Free::Apart(frames), Some(1), Some((size, few)));
                    let Some(place) = self.sibling_or_fail(cx) else {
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
            "a thread has failed at these places: {places:b}"
        );
        all.give_back(&mut cx.at);
        cx.end_thread(WELL)
    }
    /// If it fails, says at which place: how much it had got by then.
    fn sibling_or_fail(&self, cx: &mut Cx<'_, Machine>) -> Option<u64> {
        let got = || total(Count::PieceOut) + total(Count::FrameOut);
        let before = got();
        match self.sibling(cx, Crews::IsNeverThere) {
            Ok(ready) => {
                drop(ready);
                None
            }
            Err(TakeError::NoMemory) => Some(got() - before),
            Err(TakeError::Killed(_)) => unreachable!("nobody kills it"),
        }
    }
    /// Three children, and 16 threads for each of the four processes.
    fn has_crews(&self, cx: &mut Cx<'_, Machine>) {
        if self.how == 0 {
            for n in 1..4 {
                let child = (self.crew).roles(&mut cx.at, Crews::ForksThree, n);
                let child = child.expect("memory for a child");
                let ready = cx.fork(child, |_| Goes::Too, |_| {});
                let ready = ready.expect("memory for a child");
                let family = &self.crew.family;
                let made = family.with(&mut cx.at, |_, at| {
                    ready.commit(at, |_| Ok::<_, Killed>(()))
                });
                drop(made.expect("nobody ends it yet"))
            }
        }
        (1..16).for_each(|_| self.adds(cx, Crews::Sleeps));
        if self.how == 0 {
            // The other three processes' first threads sleep too, once they have made all of theirs.
            while ARE_THERE.load(Acquire) < 4 * 15 + 3 {
                cx.breathe().expect("nobody ends it yet")
            }
            turn().with(&mut cx.at, |turn, _| turn.0 = FIRST)
        }
        self.sleeps(cx)
    }
    fn sleeps(&self, cx: &mut Cx<'_, Machine>) {
        ARE_THERE.fetch_add(1, AcqRel);
        let killed = turn().wait(&mut cx.at, &cx.me, NOBODYS + 1, Until::default());
        assert!(matches!(killed, Err(Ended::Killed(_))), "it isn't its turn");
        ARE_THERE.fetch_sub(1, AcqRel);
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
impl Pooled for CrewThread {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        if self.does == Crews::IsNeverThere {
            GONE.fetch_add(1, Relaxed);
        }
    }
}
impl ThreadRole<Machine> for CrewThread {
    fn load(&self, cx: &mut Cx<'_, Machine>, _: &Launch<Machine>) -> Result<(), StartError> {
        load_code(cx, toy!("toy_keeps"))
    }
    fn syscall(&self, cx: &mut Cx<'_, Machine>, _: u16) {
        match cx.regs().call() {
            [PASS, ..] => {}
            [EXIT, ..] => panic!("a program of these rows ends in its first call"),
            call => panic!("no program of these rows calls {call:?}"),
        }
        match self.does {
            Crews::GivesANumber => self.gives_a_number(cx),
            Crews::HasANumber => {
                cx.extra(|extra| {
                    let kept = *thread_pointer(extra);
                    assert_eq!(kept, THREAD_POINTERS[1], "a new thread's thread pointer")
                });
                ARE_THERE.fetch_add(1, AcqRel);
                cx.end_thread(WELL)
            }
            Crews::Two => {
                self.adds(cx, Crews::Second);
                self.goes_in_turn(cx, true, THREE)
            }
            Crews::IsKilledLate => cx.end_thread(THREE),
            Crews::Second => self.goes_in_turn(cx, false, FIVE),
            Crews::HasACrew => {
                self.adds_many(cx);
                if self.how == 0 {
                    self.adds(cx, Crews::EndsAll)
                } else {
                    turn().with(&mut cx.at, |turn, _| turn.0 = FIRST)
                }
                self.sleeps(cx)
            }
            Crews::ForksThree => self.has_crews(cx),
            Crews::IsAlone => self.is_alone(cx),
            Crews::IsAloneAmongSleepers => self.is_alone_among_sleepers(cx),
            Crews::IsAloneBesideALateOne => self.is_alone_beside_a_late_one(cx),
            Crews::GoesLate => {
                self.sleeps(cx);
                IS_LATE.store(true, Release);
                turn().wait_prompt(&mut cx.at, &cx.me, LATE)
            }
            Crews::GivesUp => self.gives_up(cx),
            Crews::HasNoMemory => self.has_no_memory(cx),
            Crews::Sleeps => self.sleeps(cx),
            Crews::Computes => {
                ARE_THERE.fetch_add(1, AcqRel);
                while cx.breathe().is_ok() {
                    spin_loop()
                }
                ARE_THERE.fetch_sub(1, AcqRel);
            }
            Crews::LeavesAtOnce => cx.end_thread(THREE),
            Crews::EndsAll => cx.end_process(SEVEN),
            Crews::IsNeverThere => panic!("a thread runs that nobody has committed"),
        }
    }
    fn trouble(&self, _: &mut Cx<'_, Machine>, trouble: Trouble) {
        panic!("no program of these rows makes a mistake: {trouble:?}")
    }
    fn attention(&self, _: &mut Cx<'_, Machine>, _: Alerts) {
        unreachable!("nobody posts an alert")
    }
    fn ending(&self, exiting: &mut Exiting<'_, Machine>) {
        match self.does {
            Crews::Two | Crews::Second => self.says_farewell(),
            Crews::IsKilledLate => {
                turn().with(&mut exiting.at(), |turn, _| turn.0 = FIRST);
                while ARE_THERE.load(Acquire) == 0 {
                    spin_loop()
                }
            }
            Crews::GivesANumber
            | Crews::HasACrew
            | Crews::ForksThree
            | Crews::IsAlone
            | Crews::IsAloneAmongSleepers
            | Crews::IsAloneBesideALateOne
            | Crews::GoesLate
            | Crews::GivesUp
            | Crews::HasNoMemory
            | Crews::HasANumber
            | Crews::Sleeps
            | Crews::Computes
            | Crews::LeavesAtOnce
            | Crews::EndsAll
            | Crews::IsNeverThere => {}
        }
    }
}
struct CrewProcess;
impl Pooled for CrewProcess {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ProcessRole<Machine> for CrewProcess {
    fn ending(&self, _: &mut LastOut<'_, Machine>, _: End) {}
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        LOOKS.fetch_add(1, Relaxed);
        Ok(())
    }
    fn describe(&self, out: &mut StallReport) {
        write!(out, "a process with several threads").expect("room for that")
    }
}
