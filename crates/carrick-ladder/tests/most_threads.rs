//! Whoever starts a container can limit its threads and processes: [`Launch::most_threads`]. Who counts there, from when until when, and what
//! whoever comes too much hears. The kernel is the one that ships, on the fake CPU. There a test needs no luck: with one CPU, and no clock, each
//! thread runs until it sleeps or gives way.
use carrick_elf::SegmentFlags;
use carrick_guest_linux::Linux;
use carrick_kernel::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Host, Step},
    hoard::{ENOUGH, Free, Hoard, SIZES},
    hosted::{
        CODE, EXITED, LEAVE, PAGE, Part, Slow, boot_with, code, launch_as, launch_in,
        linux_program, stop,
    },
    run::packed,
    toy::load_code,
};
use carrick_linux::Packer;
use carrick_linux_abi::{Answer, Errno, Features, LINUX};
use carrick_mem::{
    Bytes, Goes, ImageBytes, MostThreads, NoFork, OneThread, Pool, Pooled, Ref, Sys, TakeError,
    as_dyn,
};
use carrick_sync::{
    Alerts, At, Current, Drain, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top,
    Until,
};
use carrick_wire::{End, How, News, PersonalityName, StartError};
use std::{
    num::NonZeroU32,
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
};

const COUNTED: PersonalityName = PersonalityName::of(b"counted");
const RAM: u64 = 16 << 20;
/// So many have room in a container of these tests, and the first process is there already.
const MOST: u32 = 5;
const LEFT: usize = MOST as usize - 1;

/// What a container's first process does. It has the machine for itself, but for the one that has started it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Test {
    EachWayTakesOne,
    LacksMemory,
    HoldsRecords,
    KeepsAPlace,
    HasAHiddenOne,
    BecomesItsSecond,
    /// It takes all its places and sleeps, so that another container can look how many it has.
    TakesAll,
    HasAllPlaces,
    ComesAndGoes,
}
impl Test {
    const ALL: [Test; 9] = [
        Test::EachWayTakesOne,
        Test::LacksMemory,
        Test::HoldsRecords,
        Test::KeepsAPlace,
        Test::HasAHiddenOne,
        Test::BecomesItsSecond,
        Test::TakesAll,
        Test::HasAllPlaces,
        Test::ComesAndGoes,
    ];
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    /// It starts a Linux program that may have one child or one thread, and says whether that has found all as it should be.
    StartsLinux,
    /// The host has launched it, so it has no limit. It starts one container for each of these tests, the next one once the last has done its part.
    Starts(&'static [Test]),
    Is(Test),
    Sleeps,
    Leaves,
    /// Its role keeps its place in the container after its end, also if it's a thread.
    LeavesItsPlace,
    /// The second thread of its process. It wants to be alone, as for an `exec`.
    IsAlone,
}
/// By which a process starts that starts others.
const STARTS: [&[Test]; 8] = [
    &[Test::EachWayTakesOne],
    &[Test::LacksMemory],
    &[Test::HoldsRecords],
    &[Test::KeepsAPlace],
    &[Test::HasAHiddenOne],
    &[Test::BecomesItsSecond],
    &[Test::TakesAll, Test::HasAllPlaces],
    &[Test::ComesAndGoes],
];
/// What [`Does::StartsLinux`] starts: what Linux is launched with, and the image.
static LINUX_LAUNCH: Mutex<Option<(Vec<u8>, ImageBytes)>> = Mutex::new(None);
/// So many tests have done their part.
static DONE: AtomicU32 = AtomicU32::new(0);
/// So many threads have said farewell.
static LEFT_BY: AtomicU32 = AtomicU32::new(0);

struct Counted<S: Sys> {
    threads: Pool<Member<S>>,
    processes: Pool<Whole<S>>,
    hidden: Pool<Unseen<S>>,
    family: Locked<Kept<S>, FamilyL, S>,
    never: Gate<Never, ObjectL, S>,
}
/// The place of a process or thread that has ended.
struct Kept<S: Sys>(Option<OneThread<S>>);
impl<S: Sys> Law for Kept<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct Never;
impl State for Never {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "what never comes";
    fn ready(&self, _: &(), (): &()) -> bool {
        false
    }
    fn take(&mut self, _: &(), (): &()) {}
}
struct Member<S: Sys> {
    all: &'static Counted<S>,
    does: Does,
}
impl<S: Sys> Pooled for Member<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
struct Whole<S: Sys> {
    all: &'static Counted<S>,
    does: Does,
}
impl<S: Sys> Pooled for Whole<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// What a hidden thread does here: nothing.
struct Unseen<S: Sys>(&'static Counted<S>);
impl<S: Sys> Pooled for Unseen<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> HiddenRole<S> for Unseen<S> {
    fn lives(&self, cx: &mut Hidden<'_, S>) {
        let end = self.0.never.wait(&mut cx.at, &cx.me, (), Until::default());
        assert!(end.is_err(), "it never comes")
    }
}

/// How a program gets one more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Thread,
    Copy,
    /// A child in its parent's memory.
    Lent,
    /// A child that begins empty.
    Inside,
}
const WAYS: [Way; 4] = [Way::Thread, Way::Copy, Way::Lent, Way::Inside];
/// One that is ready, and nobody has committed it.
enum Ready<'a, S: Sys> {
    Thread(SiblingReady<'a, S>),
    Process(ForkReady<'a, S>),
}
/// One that is there.
enum There<S: Sys> {
    Thread(Ref<Thread<S>>),
    Process(Ref<Process<S>>),
}
#[derive(Debug, PartialEq, Eq)]
enum Not {
    Memory,
    Room,
}
impl From<NoFork> for Not {
    fn from(why: NoFork) -> Not {
        match why {
            NoFork::NoMemory => Not::Memory,
            NoFork::TooMany => Not::Room,
            NoFork::Killed(_) => panic!("nobody ends the maker"),
        }
    }
}
impl From<NoThread> for Not {
    fn from(why: NoThread) -> Not {
        match why {
            NoThread::NoMemory => Not::Memory,
            NoThread::TooMany => Not::Room,
            NoThread::Killed(_) => panic!("nobody ends the maker"),
        }
    }
}
impl From<TakeError> for Not {
    fn from(why: TakeError) -> Not {
        NoThread::from(why).into()
    }
}
fn exits<S: Sys>(cx: &mut Cx<'_, S>) {
    cx.end_process(End {
        how: How::Exited,
        code: 0,
    })
}
fn closed<S: Sys>(at: &mut At<'_, Top>, me: &Current<'_, S>, process: &Process<S>) -> How {
    let end = process.closed(at, me, Until::default());
    end.expect("nobody ends whoever waits").how
}
fn starts<S: Sys>(
    cx: &mut Cx<'_, S>,
    personality: PersonalityName,
    (payload, image): (&[u8], Option<ImageBytes>),
    most: u32,
) -> Ref<Process<S>> {
    let payload = Bytes::new(&mut cx.at, payload);
    let payload = payload.and_then(|payload| payload.share(&mut cx.at));
    let what = Launch {
        payload: payload.expect("there is memory"),
        stdio: [None, None, None],
        image,
        most_threads: NonZeroU32::new(most).map(MostThreads::of),
    };
    let made = cx.kernel().launch(&mut cx.at, personality, what);
    made.expect("a container")
}
/// Two have room there: the program, and one more.
fn starts_linux<S: Sys>(cx: &mut Cx<'_, S>) -> End {
    let launch = LINUX_LAUNCH.lock().expect("nobody panics").take();
    let (payload, image) = launch.expect("somebody has put it there");
    let program = starts(cx, LINUX, (&payload, Some(image)), 2);
    let end = program.closed(&mut cx.at, &cx.me, Until::default());
    end.expect("nobody ends whoever waits")
}

impl<S: Sys> Counted<S> {
    fn new() -> Self {
        Counted {
            threads: Pool::new::<S>(),
            processes: Pool::new::<S>(),
            hidden: Pool::new::<S>(),
            family: Locked::new(Kept(None)),
            never: Gate::new(Never),
        }
    }
    fn roles(&'static self, at: &mut At<'_, Top>, does: Does) -> Result<Roles<S>, TakeError> {
        let all = self;
        let process = Ref::new(at, &self.processes, Whole { all, does })?;
        let thread = Ref::new(at, &self.threads, Member { all, does })?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
    fn ready<'a>(
        &'static self,
        cx: &mut Cx<'a, S>,
        way: Way,
        does: Does,
    ) -> Result<Ready<'a, S>, Not> {
        let roles = self.roles(&mut cx.at, does)?;
        Ok(match way {
            Way::Thread => Ready::Thread(cx.sibling(roles.thread, |_, _| ())?),
            Way::Copy => Ready::Process(cx.fork(roles, |_| Goes::Too, |_| ())?),
            Way::Lent => Ready::Process(cx.lend(roles, Maker::GoesOn, |_, _| ())?),
            Way::Inside => {
                let what = Bytes::new(&mut cx.at, &[0])?;
                let what = Description::of(cx, what)?;
                Ready::Process(cx.launch_inside(roles, what)?)
            }
        })
    }
    fn commits(&self, cx: &mut Cx<'_, S>, ready: Ready<'_, S>) -> There<S> {
        let yes = |_: &mut At<'_, FamilyL>| Ok::<_, Killed>(());
        self.family.with(&mut cx.at, |_, at| match ready {
            Ready::Thread(ready) => {
                There::Thread(ready.commit(at, yes).expect("nobody ends the maker"))
            }
            Ready::Process(ready) => {
                let made = ready.commit(at, yes).expect("nobody ends the maker");
                There::Process(made.process)
            }
        })
    }
    fn one_more(&'static self, cx: &mut Cx<'_, S>, way: Way, does: Does) -> Result<There<S>, Not> {
        let ready = self.ready(cx, way, does)?;
        Ok(self.commits(cx, ready))
    }
    fn child(&'static self, cx: &mut Cx<'_, S>, does: Does) -> Ref<Process<S>> {
        match self.one_more(cx, Way::Copy, does) {
            Ok(There::Process(child)) => child,
            Ok(There::Thread(_)) => unreachable!("it's a copy"),
            Err(why) => panic!("no child: {why:?}"),
        }
    }
    fn sibling(&'static self, cx: &mut Cx<'_, S>, does: Does) -> Ref<Thread<S>> {
        match self.one_more(cx, Way::Thread, does) {
            Ok(There::Thread(thread)) => thread,
            Ok(There::Process(_)) => unreachable!("it's a thread"),
            Err(why) => panic!("no thread: {why:?}"),
        }
    }
    /// So many more fit in just now. All of them are ready at once, and nobody commits any.
    fn room(&'static self, cx: &mut Cx<'_, S>) -> usize {
        let mut all = Vec::new();
        loop {
            match self.ready(cx, Way::Thread, Does::Leaves) {
                Ok(one) => all.push(one),
                Err(why) => {
                    assert_eq!(why, Not::Room, "the next one");
                    return all.len();
                }
            }
            assert!(all.len() <= MOST as usize, "there is no limit")
        }
    }
    fn sleeps(&self, cx: &mut Cx<'_, S>) {
        let end = self.never.wait(&mut cx.at, &cx.me, (), Until::default());
        assert!(end.is_err(), "it never comes")
    }

    fn starts(&'static self, cx: &mut Cx<'_, S>, tests: &[Test]) {
        // Without a limit more fit in than in any container of these tests. They count all the same, and whoever ends the container looks.
        let many: Vec<_> = (0..2 * MOST)
            .map(|_| self.ready(cx, Way::Thread, Does::Leaves))
            .collect();
        assert!(many.iter().all(Result::is_ok), "there is a limit");
        drop(many);
        DONE.store(0, Relaxed);
        let mut all = Vec::new();
        for (done, test) in (1..).zip(tests) {
            let payload = [STARTS.len() as u8 + *test as u8];
            all.push(starts(cx, COUNTED, (&payload, None), MOST));
            while DONE.load(Relaxed) < done {
                cx.give_way()
            }
        }
        for process in all {
            let container = process.container().clone();
            drop(process);
            container.end(&mut cx.at, Kill::Asked);
            let end = container.empty(&mut cx.at, &cx.me, Until::default());
            end.expect("nobody ends whoever waits");
        }
    }
    fn does(&'static self, cx: &mut Cx<'_, S>, test: Test) {
        match test {
            Test::EachWayTakesOne => self.each_way_takes_one(cx),
            Test::LacksMemory => self.lacks_memory(cx),
            Test::HoldsRecords => self.holds_records(cx),
            Test::KeepsAPlace => {
                self.keeps_a_place(cx);
                self.keeps_a_threads_place(cx)
            }
            Test::HasAHiddenOne => self.has_a_hidden_one(cx),
            Test::BecomesItsSecond => {
                self.sibling(cx, Does::IsAlone);
                return self.sleeps(cx);
            }
            Test::TakesAll => {
                for way in WAYS {
                    let one = self.one_more(cx, way, Does::Sleeps);
                    assert!(one.is_ok(), "no room for {way:?}")
                }
                assert_eq!(self.room(cx), 0, "all have room, and no more")
            }
            Test::HasAllPlaces => {
                assert_eq!(self.room(cx), LEFT, "another container is full")
            }
            Test::ComesAndGoes => self.comes_and_goes(cx),
        }
        DONE.fetch_add(1, Relaxed);
        self.sleeps(cx)
    }
    /// A thread and each kind of child. Then none of them has room, and that leaves nothing. All of them go, and there is as much room as before.
    fn each_way_takes_one(&'static self, cx: &mut Cx<'_, S>) {
        assert_eq!(self.room(cx), LEFT, "beside the first process");
        let mut processes = Vec::new();
        for (n, way) in (1..).zip(WAYS) {
            let does = match way {
                Way::Thread => Does::Leaves,
                Way::Copy | Way::Lent | Way::Inside => Does::Sleeps,
            };
            match self.one_more(cx, way, does) {
                Ok(There::Thread(_)) => {}
                Ok(There::Process(child)) => processes.push(child),
                Err(why) => panic!("no {way:?}: {why:?}"),
            }
            assert_eq!(self.room(cx), LEFT - n, "after {way:?}")
        }
        for way in WAYS {
            let one = self.one_more(cx, way, Does::Sleeps);
            assert!(matches!(one, Err(Not::Room)), "{way:?} has room")
        }
        for child in processes {
            child.end(&mut cx.at, Kill::Asked);
            assert_eq!(closed(&mut cx.at, &cx.me, &child), How::Killed)
        }
        // The thread went meanwhile.
        assert_eq!(LEFT_BY.load(Relaxed), 1, "threads that went by themselves");
        assert_eq!(self.room(cx), LEFT, "all of them have gone")
    }
    /// Each of the four fails at each place where it can, and then there is as much room as before.
    fn lacks_memory(&'static self, cx: &mut Cx<'_, S>) {
        for way in WAYS {
            let mut all = Hoard::<S>::new(&mut cx.at, RAM);
            let fails = |cx: &mut Cx<'_, S>| match self.ready(cx, way, Does::Sleeps) {
                Ok(_) => false,
                Err(why) => {
                    assert_eq!(
                        why,
                        Not::Memory,
                        "{way:?} lacks memory and hears something else"
                    );
                    true
                }
            };
            let mut frames = 0;
            all.leave(&mut cx.at, Free::Apart(frames), Some(0), None);
            while fails(cx) {
                frames += 1;
                all.leave(&mut cx.at, Free::Apart(frames), Some(0), None)
            }
            assert!(frames > 0, "{way:?} needs no memory");
            let mut failed = 0;
            for size in 0..SIZES {
                for few in 0..ENOUGH {
                    all.leave(&mut cx.at, Free::Apart(0), Some(1), Some((size, few)));
                    if !fails(cx) {
                        break;
                    }
                    failed += 1
                }
            }
            assert!(failed > 0, "{way:?} needs nothing of the heap");
            all.give_back(&mut cx.at);
            cx.breathe().expect("nobody ends the maker");
            assert_eq!(self.room(cx), LEFT, "after {way:?} has failed")
        }
    }
    /// A thread has gone, and a process has ended, and somebody in the kernel still has the record of each.
    fn holds_records(&'static self, cx: &mut Cx<'_, S>) {
        let thread = self.sibling(cx, Does::Leaves);
        assert_eq!(self.room(cx), LEFT - 1, "a thread is there");
        while LEFT_BY.load(Relaxed) == 0 {
            cx.give_way()
        }
        assert_eq!(self.room(cx), LEFT, "somebody has an ended thread's record");
        drop(thread);

        let child = self.child(cx, Does::Leaves);
        assert_eq!(self.room(cx), LEFT - 1, "a child is there");
        assert_eq!(closed(&mut cx.at, &cx.me, &child), How::Exited);
        assert_eq!(
            self.room(cx),
            LEFT,
            "somebody has an ended process's record"
        );
        drop(child)
    }
    /// Its personality may count a process that has ended, as Linux does until somebody has waited for it.
    fn keeps_a_place(&'static self, cx: &mut Cx<'_, S>) {
        let child = self.child(cx, Does::LeavesItsPlace);
        assert_eq!(closed(&mut cx.at, &cx.me, &child), How::Exited);
        drop(child);
        assert_eq!(self.room(cx), LEFT - 1, "its personality has its place");
        let kept = self.family.with(&mut cx.at, |kept, _| kept.0.take());
        assert!(kept.is_some(), "it has been given none");
        drop(kept);
        assert_eq!(self.room(cx), LEFT, "its personality has let go")
    }
    /// A thread's place goes back as its personality says, and not only once it has retired.
    fn keeps_a_threads_place(&'static self, cx: &mut Cx<'_, S>) {
        let gone = LEFT_BY.load(Relaxed);
        drop(self.sibling(cx, Does::LeavesItsPlace));
        while LEFT_BY.load(Relaxed) == gone {
            cx.give_way()
        }
        let kept = self.family.with(&mut cx.at, |kept, _| kept.0.take());
        assert!(kept.is_some(), "a thread has been given none");
        assert_eq!(self.room(cx), LEFT - 1, "its personality has its place");
        drop(kept);
        assert_eq!(self.room(cx), LEFT, "its personality has let go")
    }
    fn has_a_hidden_one(&'static self, cx: &mut Cx<'_, S>) {
        let hidden = cx.hidden_one(|at, _| {
            let role = Ref::new(at, &self.hidden, Unseen(self))?;
            Ok(as_dyn!(role, dyn HiddenRole<S>))
        });
        drop(hidden.expect("there is memory"));
        assert_eq!(self.room(cx), LEFT, "beside a hidden thread")
    }
    /// The first thread has gone by then, and this one is all that the process has.
    fn is_alone(&'static self, cx: &mut Cx<'_, S>) {
        assert_eq!(self.room(cx), LEFT - 1, "two threads are there");
        let sole = cx.narrow().expect("nobody ends it");
        cx.reopen(sole);
        assert_eq!(self.room(cx), LEFT, "the second thread is the process now");
        DONE.fetch_add(1, Relaxed);
        self.sleeps(cx)
    }
    /// A thread, a child and one that lacks room, each time.
    fn comes_and_goes(&'static self, cx: &mut Cx<'_, S>) {
        for n in 0..TIMES {
            let others = [(); LEFT - 1].map(|()| self.ready(cx, Way::Thread, Does::Leaves));
            let way = WAYS[n % WAYS.len()];
            let gone = LEFT_BY.load(Relaxed);
            let one = self.one_more(cx, way, Does::Leaves);
            let Ok(one) = one else {
                panic!("no {way:?} at round {n}");
            };
            let late = self.one_more(cx, way, Does::Leaves);
            assert!(matches!(late, Err(Not::Room)), "{way:?} has room");
            match one {
                There::Process(child) => {
                    closed(&mut cx.at, &cx.me, &child);
                }
                There::Thread(_) => {
                    while LEFT_BY.load(Relaxed) == gone {
                        cx.give_way()
                    }
                }
            }
            drop(others)
        }
    }
}
/// So many rounds are in one run, and the test has two.
const TIMES: usize = 1_000;
impl<S: Sys> Named for Counted<S> {
    const NAME: PersonalityName = COUNTED;
}
impl<S: Sys> Personality<S> for Counted<S> {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let which = usize::from(what.payload[0]);
        if let Some(image) = what.image {
            let launch = (what.payload[1..].to_vec(), image);
            *LINUX_LAUNCH.lock().expect("nobody panics") = Some(launch);
            return Ok(self.roles(at, Does::StartsLinux)?);
        }
        let does = match STARTS.get(which) {
            Some(tests) => Does::Starts(tests),
            None => Does::Is(Test::ALL[which - STARTS.len()]),
        };
        Ok(self.roles(at, does)?)
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
impl<S: Sys> ThreadRole<S> for Member<S> {
    /// Whoever is a copy goes on behind its maker's call, and makes the next one.
    fn load(&self, cx: &mut Cx<'_, S>, _: &Bytes<S>) -> Result<(), StartError> {
        load_code(cx, &code(&[LEAVE; 2]))
    }
    /// Everybody does all that it does in its only call.
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let all = self.all;
        match self.does {
            Does::Starts(tests) => {
                all.starts(cx, tests);
                exits(cx)
            }
            Does::StartsLinux => {
                let end = starts_linux(cx);
                cx.end_process(end)
            }
            Does::Is(test) => all.does(cx, test),
            Does::Sleeps => all.sleeps(cx),
            Does::IsAlone => all.is_alone(cx),
            Does::Leaves | Does::LeavesItsPlace => cx.end_thread(End {
                how: How::Exited,
                code: 0,
            }),
        }
    }
    fn trouble(&self, _: &mut Cx<'_, S>, trouble: Trouble) {
        unreachable!("no program makes a mistake: {trouble:?}")
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("nobody posts an alert")
    }
    fn ending(&self, exiting: &mut Exiting<'_, S>) {
        if self.does == Does::LeavesItsPlace
            && let Some(its) = exiting.place()
        {
            let before = (self.all.family).with(&mut exiting.at(), |kept, _| kept.0.replace(its));
            assert!(before.is_none(), "only one of them ends")
        }
        if [Does::Leaves, Does::LeavesItsPlace].contains(&self.does) {
            LEFT_BY.fetch_add(1, Relaxed);
        }
    }
}
impl<S: Sys> ProcessRole<S> for Whole<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, _: End) {
        if self.does == Does::LeavesItsPlace {
            let its = last.place();
            let before = (self.all.family).with(&mut last.at(), |kept, _| {
                std::mem::replace(&mut kept.0, its)
            });
            assert!(before.is_none(), "only one of them ends")
        }
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, _: &mut StallReport) {}
}

/// A Linux program has room for one child. That ends, and until somebody has waited for it there is no room for another one *(record: `task_limit`)*. Then
/// there is. While that one is there, the program gets neither a third process nor a thread, and both times it hears EAGAIN: fork(2), pthread_create(3).
///
/// With vfork(2) the first child has given its memory back before the program goes on. So whether it's still on its way out or has ended, it counts.
#[test]
fn a_linux_program_hears_that_it_has_too_many() {
    const FORK: u64 = 57;
    const CLONE: u64 = 56;
    const VFORK: u64 = 58;
    const WAIT4: u64 = 61;
    const EXIT_GROUP: u64 = 231;
    /// `CLONE_VM`, `CLONE_FS`, `CLONE_FILES`, `CLONE_SIGHAND` and `CLONE_THREAD`.
    const A_THREAD: u64 = 0x1_0f00;
    let again = Answer::from(Errno::EAGAIN).register();
    // A child finds itself here, and so does whoever hears another answer than it should.
    let mut steps = vec![Step::Call([EXIT_GROUP, 3, 0])];
    for (call, answer) in [
        ([VFORK, 0, 0], 2),
        ([FORK, 0, 0], again),
        ([CLONE, A_THREAD, 0], again),
        ([WAIT4, 2, 0], 2),
        ([FORK, 0, 0], 3),
        ([FORK, 0, 0], again),
        ([CLONE, A_THREAD, 0], again),
    ] {
        let back = steps.len() as u64 + 1;
        steps.extend([Step::Call(call), Step::Until { back, n: answer }])
    }
    steps.push(Step::Call([EXIT_GROUP, 7, 0]));
    let code = code(&steps);
    let own = Part {
        at: CODE,
        may: SegmentFlags::EXECUTE,
        bytes: &code,
        len: code.len(),
    };
    let what = linux_program(Features::default(), &[own], CODE + Step::LEN);
    alone("a_linux_program_hears_that_it_has_too_many", || {
        let mut host = boots();
        let image = packed(Packer::new(), what.files.clone());
        let there = host.map_image(image.file());
        let payload = [&[0], &what.payload[..]].concat();
        launch_in(&mut host, COUNTED, Some(&there), 1, [0; 3], &payload);
        let mut slow = Slow::new(PAGE);
        slow.serve(&mut host, |_, _| ());
        let (how, code) = (How::Exited, 7);
        let end = News::Ended(End { how, code });
        assert_eq!(slow.news.last(), Some(&(1, end)), "how it ended");
        stop(host)
    })
}
fn boots() -> Host {
    let mut host = boot_with(1, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            kinds.link::<Linux<_>>(at)?;
            kinds.add(at, Counted::new())
        })
    });
    host.stop_the_clock();
    host
}
fn has_done(host: &mut Host, slow: &mut Slow, tests: &[Test]) {
    let which = STARTS.iter().position(|one| *one == tests);
    let which = which.expect("one of those that can be started") as u8;
    slow.news.clear();
    launch_as(host, COUNTED, 1, [0; 3], &[which]);
    slow.serve(host, |_, _| ());
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended")
}
/// A process starts a container for each of these, one after the other, and has the machine for itself.
fn does(name: &str, tests: &[Test]) {
    alone(name, || {
        let mut host = boots();
        has_done(&mut host, &mut Slow::new(PAGE), tests);
        stop(host)
    })
}
#[test]
fn a_thread_and_each_kind_of_child_takes_one_place() {
    does(
        "a_thread_and_each_kind_of_child_takes_one_place",
        &[Test::EachWayTakesOne],
    )
}
#[test]
fn whoever_lacks_memory_takes_no_place() {
    does("whoever_lacks_memory_takes_no_place", &[Test::LacksMemory])
}
#[test]
fn a_record_that_somebody_has_takes_no_place() {
    does(
        "a_record_that_somebody_has_takes_no_place",
        &[Test::HoldsRecords],
    )
}
#[test]
fn a_personality_may_keep_a_place() {
    does("a_personality_may_keep_a_place", &[Test::KeepsAPlace])
}
#[test]
fn a_hidden_thread_takes_no_place() {
    does("a_hidden_thread_takes_no_place", &[Test::HasAHiddenOne])
}
#[test]
fn a_second_thread_that_is_alone_takes_one_place() {
    does(
        "a_second_thread_that_is_alone_takes_one_place",
        &[Test::BecomesItsSecond],
    )
}
#[test]
fn each_container_has_its_own_places() {
    does(
        "each_container_has_its_own_places",
        &[Test::TakesAll, Test::HasAllPlaces],
    )
}
/// As much is out after 2,000 rounds as after 1,000, with a limit that each of them has reached.
#[test]
fn places_that_come_and_go_leave_nothing() {
    alone("places_that_come_and_go_leave_nothing", || {
        let (mut host, mut slow) = (boots(), Slow::new(PAGE));
        let has = [(); 2].map(|()| {
            has_done(&mut host, &mut slow, &[Test::ComesAndGoes]);
            host.out()
        });
        assert_eq!(has[0], has[1], "what is out after 1,000 and after 2,000");
        stop(host)
    })
}
