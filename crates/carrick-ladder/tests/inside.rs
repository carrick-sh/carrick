//! A running program starts a process that begins empty: [`Cx::launch_inside`]. What the child has of its maker, what its
//! description counts for, how its maker hears that it has loaded or won't, and what is left of it. The kernel is the one that ships, on the
//! fake CPU. There a test needs no luck: with one CPU, and no clock, the child runs only when its maker sleeps.
use carrick_arch::{Access, Pages, Rights, UserVa, VaRange};
use carrick_kernel::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Host},
    hoard::{ENOUGH, Free, Hoard, SIZES},
    hosted::{EXITED, KILLED, LEAVE, PAGE, Slow, boot_with, code, launch_as, stop},
    toy::{load_code, map_pages},
};
use carrick_mem::{
    Bytes, Goes, NoFork, NotTaken, Pool, Pooled, Ref, Sys, TakeError, UserRange, Walk, as_dyn,
};
use carrick_sync::{
    Alerts, At, Drain, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top, Until,
};
use carrick_wire::{CpuId, End, How, PersonalityName, StartError};
use std::{
    mem::take,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::Relaxed},
    },
};

const NEST: PersonalityName = PersonalityName::of(b"nest");
const RAM: u64 = 16 << 20;
/// Where the maker has a page of its own.
const ITS_PAGE: u64 = 2 << 20;
/// Longer than a page.
const LONG: usize = 5 * PAGE;
/// A stack, and a space without any table but its first.
const EMPTY: usize = 4 + 1;

/// How each child's role has heard of its end.
static ENDS: Mutex<Vec<End>> = Mutex::new(Vec::new());
/// So many children's roles have gone.
static GONE: AtomicU32 = AtomicU32::new(0);
/// So many children have made a step.
static STEPS: AtomicU32 = AtomicU32::new(0);
/// A child has begun a load that never ends.
static WAITS: AtomicBool = AtomicBool::new(false);
/// What the container uses while a child loads.
static USES: AtomicUsize = AtomicUsize::new(0);
fn ends() -> Vec<How> {
    let ends = take(&mut *ENDS.lock().expect("a panic ends the process"));
    ends.iter().map(|end| end.how).collect()
}

/// What a test's first process does. It has the machine for itself.
#[derive(Clone, Copy)]
enum Test {
    HasNothingOfItsMakers,
    Counts,
    EndsOnce,
    IsKilled,
    HasNoMemory,
    HasNoMemoryToLoad,
    Outlives,
    Leaves,
}
impl Test {
    const ALL: [Test; 8] = [
        Test::HasNothingOfItsMakers,
        Test::Counts,
        Test::EndsOnce,
        Test::IsKilled,
        Test::HasNoMemory,
        Test::HasNoMemoryToLoad,
        Test::Outlives,
        Test::Leaves,
    ];
    /// It's launched with this.
    fn payload(self) -> [u8; 1] {
        [self as u8]
    }
    fn read(payload: &[u8]) -> Test {
        Test::ALL[usize::from(payload[0])]
    }
}
/// What a child does with its description, whose bytes are for the test alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Child {
    /// Says what it finds. Its program exits.
    Looks(ContainerNr),
    Loads,
    /// The only one with code, which exits.
    HasCode,
    /// Its program sleeps for ever.
    Sleeps,
    Fails,
    /// As a load does whose file never comes.
    NeverLoads,
    /// Its load wants a page.
    WantsAPage,
    /// Has two children that sleep, and exits. It makes the second one while the first still lives.
    MakesTwo,
}
#[derive(Clone, Copy)]
enum Does {
    Makes(Test),
    Is(Child),
}
struct Nest<S: Sys> {
    threads: Pool<Member<S>>,
    processes: Pool<Whole>,
    family: Locked<Family, FamilyL, S>,
    never: Gate<Never, ObjectL, S>,
}
struct Family;
impl Law for Family {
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
    all: &'static Nest<S>,
    does: Does,
}
struct Whole {
    is_child: bool,
}
impl Pooled for Whole {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        if self.is_child {
            GONE.fetch_add(1, Relaxed);
        }
    }
}
impl<S: Sys> Pooled for Member<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}

/// What the container of whoever asks uses.
fn uses<S: Sys>(cx: &mut Cx<'_, S>) -> usize {
    let tally = cx.process().container().tally().clone();
    Walk::over_all(&mut cx.at.lend()).found(&tally).0
}
#[expect(clippy::disallowed_methods, reason = "this is the program's door here")]
fn range(len: usize) -> UserRange {
    UserRange::new(ITS_PAGE, len).expect("in the user half")
}
fn has_pages<S: Sys>(cx: &mut Cx<'_, S>, n: usize) -> Result<(), StartError> {
    let pages = VaRange {
        start: UserVa::new(ITS_PAGE).expect("a user address"),
        pages: Pages(n),
    };
    let rights = Rights {
        write: true,
        execute: false,
    };
    map_pages(&cx.space, &mut cx.at, &cx.me, pages, rights)?;
    let first = cx
        .space
        .resolve(&mut cx.at, &cx.me, pages.start, Access::Write);
    first.map(drop).or(Err(StartError::NoMemory))
}
fn bytes<S: Sys>(cx: &mut Cx<'_, S>, len: usize) -> Bytes<S> {
    Bytes::new(&mut cx.at, &vec![7; len]).expect("there is memory")
}
fn exits<S: Sys>(cx: &mut Cx<'_, S>) {
    let (how, code) = (How::Exited, 0);
    cx.end_process(End { how, code })
}
/// Whether a child was made at all, and then what came of it.
type Made<S> = Result<Ref<Process<S>>, NoFork>;
impl<S: Sys> Nest<S> {
    fn new() -> Self {
        Nest {
            threads: Pool::new::<S>(),
            processes: Pool::new::<S>(),
            family: Locked::new(Family),
            never: Gate::new(Never),
        }
    }
    fn roles(&'static self, at: &mut At<'_, Top>, does: Does) -> Result<Roles<S>, TakeError> {
        let is_child = matches!(does, Does::Is(_));
        let process = Ref::new(at, &self.processes, Whole { is_child })?;
        let thread = Ref::new(at, &self.threads, Member { all: self, does })?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
    fn ready<'a>(
        &'static self,
        cx: &mut Cx<'a, S>,
        child: Child,
        what: Description<S>,
    ) -> Result<ForkReady<'a, S>, NoFork> {
        let roles = self.roles(&mut cx.at, Does::Is(child))?;
        cx.launch_inside(roles, what)
    }
    fn commit(&self, cx: &mut Cx<'_, S>, ready: ForkReady<'_, S>) -> Ref<Process<S>> {
        self.family.with(&mut cx.at, |_, at| {
            let made = ready.commit(at, |_| Ok::<_, Killed>(()));
            made.expect("nobody has ended it").process
        })
    }
    fn launches(&'static self, cx: &mut Cx<'_, S>, child: Child, len: usize) -> Made<S> {
        let what = bytes(cx, len);
        let what = Description::of(cx, what)?;
        let ready = self.ready(cx, child, what)?;
        Ok(self.commit(cx, ready))
    }
    fn child(&'static self, cx: &mut Cx<'_, S>, child: Child) -> Ref<Process<S>> {
        self.launches(cx, child, 1).expect("there is memory")
    }
    fn hears(cx: &mut Cx<'_, S>, child: &Process<S>) -> Result<(), StartError> {
        let how = child.loaded_or_gone(&mut cx.at, &cx.me, Until::default());
        how.expect("nobody ends the maker")
    }
    fn sees_its_end(cx: &mut Cx<'_, S>, child: &Process<S>) -> How {
        let end = child.closed(&mut cx.at, &cx.me, Until::default());
        end.expect("nobody ends the maker").how
    }

    fn has_nothing_of_its_makers(&'static self, cx: &mut Cx<'_, S>) {
        has_pages(cx, 1).expect("there is memory");
        let here = CpuSet::only(CpuId(1));
        assert!(cx.may_run_on(here), "the machine has it");
        let us = cx.process().container().number();
        let child = self.child(cx, Child::Looks(us));
        assert_eq!(Self::hears(cx, &child), Ok(()), "how it loaded");
        assert_eq!(Self::sees_its_end(cx, &child), How::Exited);
        assert_eq!(STEPS.load(Relaxed), 1, "steps of its program");
        assert_eq!(ends(), [How::Exited])
    }
    /// The child's side of that.
    fn looks(&self, cx: &mut Cx<'_, S>, makers: ContainerNr) {
        let start = UserVa::new(ITS_PAGE).expect("a user address");
        let found = cx.space.resolve(&mut cx.at, &cx.me, start, Access::Read);
        assert!(found.is_err(), "its maker's page is in its memory");
        let its = cx.process().container().number();
        assert_eq!(its, makers, "its container");
        let most = cx.process().clone().most_pages(&mut cx.at);
        assert_eq!(most, cx.space.pages_now(), "the most that it has had");
        let thread = cx.thread().clone();
        let may = (self.family).with(&mut cx.at, |_, at| thread.allowed(&mut at.lend()));
        assert_eq!(may, CpuSet::only(CpuId(1)), "where it may run");
        // Behind that. If it may run anywhere, it's still at the right one by chance.
        assert_eq!(cx.cpu(), CpuId(1), "where it runs")
    }

    /// Both ways to get a description, and each before a child has it, while the child loads, and after.
    fn counts(&'static self, cx: &mut Cx<'_, S>) {
        has_pages(cx, LONG / PAGE).expect("there is memory");
        // Now its pages are there, and count.
        drop(cx.bytes_from(range(LONG)).expect("there is memory"));
        let before = uses(cx);
        for (len, pages) in [(1, 1), (PAGE, 1), (PAGE + 1, 2), (LONG, 8)] {
            let what = cx.description_from(range(len)).expect("there is memory");
            assert_eq!(uses(cx) - before, pages, "with a copy of {len} bytes");
            drop(what);
            assert_eq!(uses(cx), before, "after a copy of {len} bytes");
            let what = bytes(cx, len);
            let what = Description::of(cx, what).expect("there is memory");
            assert_eq!(uses(cx) - before, pages, "with {len} bytes that it had");

            let ready = self.ready(cx, Child::Sleeps, what);
            let ready = ready.expect("there is memory");
            let child = self.commit(cx, ready);
            assert_eq!(Self::hears(cx, &child), Ok(()), "how it loaded");
            let while_it_loads = USES.load(Relaxed) - before;
            assert_eq!(while_it_loads, pages + EMPTY, "as it loads {len} bytes");
            assert_eq!(uses(cx) - before, EMPTY, "once it has loaded {len} bytes");
            child.end(&mut cx.at, Kill::Asked);
            assert_eq!(Self::sees_its_end(cx, &child), How::Killed);
            drop(child);
            assert_eq!(uses(cx), before, "after a child with {len} bytes")
        }
        let too_long = cx.description_from(range(Bytes::<S>::MOST + 1));
        assert!(matches!(too_long, Err(NotTaken::TooLong)));
        // Its second page isn't there.
        let has_no_end = cx.description_from(range(LONG + 1));
        assert!(matches!(has_no_end, Err(NotTaken::Access(_))));
        drop((too_long, has_no_end));
        assert_eq!(uses(cx), before, "after two that never came")
    }

    /// Whoever was committed hears of its end once, however it ends. Nobody else ever does, and its role goes too.
    fn ends_once(&'static self, cx: &mut Cx<'_, S>) {
        let gone = |cx: &mut Cx<'_, S>, what: &str| {
            cx.breathe().expect("nobody ends the maker");
            assert_eq!(GONE.swap(0, Relaxed), 1, "roles gone: {what}")
        };
        let bad = self.child(cx, Child::Fails);
        assert_eq!(Self::hears(cx, &bad), Err(StartError::BadProgram));
        assert_eq!(ends(), [How::Killed], "as its maker hears that it failed");
        drop(bad);
        gone(cx, "a load that fails");

        let stuck = self.child(cx, Child::NeverLoads);
        // It has the CPU until it sleeps.
        cx.give_way();
        assert!(WAITS.load(Relaxed), "it hasn't begun to load");
        stuck.end(&mut cx.at, Kill::Asked);
        assert_eq!(Self::hears(cx, &stuck), Err(StartError::Killed));
        assert_eq!(ends(), [How::Killed], "a kill in the load");
        drop(stuck);
        gone(cx, "a kill in the load");

        let early = self.child(cx, Child::Loads);
        early.end(&mut cx.at, Kill::Asked);
        assert_eq!(Self::hears(cx, &early), Err(StartError::Killed));
        assert_eq!(ends(), [How::Killed], "a kill before the first step");
        drop(early);
        gone(cx, "a kill before the first step");

        let copy = self.roles(&mut cx.at, Does::Is(Child::Loads));
        let copy = cx.fork(copy.expect("there is memory"), |_| Goes::Too, |_| ());
        let copy = self.commit(cx, copy.expect("there is memory"));
        copy.end(&mut cx.at, Kill::Asked);
        assert_eq!(Self::sees_its_end(cx, &copy), How::Killed);
        assert_eq!(ends(), [How::Killed], "a copy that never made a step");
        drop(copy);
        gone(cx, "a copy that never made a step");

        for is_refused in [false, true] {
            let what = bytes(cx, 1);
            let what = Description::of(cx, what).expect("there is memory");
            let ready = self.ready(cx, Child::Loads, what);
            let ready = ready.expect("there is memory");
            if is_refused {
                self.family.with(&mut cx.at, |_, at| {
                    let made = ready.commit(at, |_| Err(None::<Killed>));
                    assert!(matches!(made, Err(None)), "the family refuses")
                })
            } else {
                drop(ready)
            }
            gone(cx, "nobody ever saw it");
            assert_eq!(ends(), [], "nobody ever saw it: refused is {is_refused}")
        }
        assert_eq!(STEPS.load(Relaxed), 0, "steps of those children")
    }

    /// Its child is ready, and then somebody ends the maker. So there never is a child.
    fn is_killed(&'static self, cx: &mut Cx<'_, S>) {
        let what = bytes(cx, 1);
        let what = Description::of(cx, what).expect("there is memory");
        let ready = self.ready(cx, Child::Loads, what);
        let ready = ready.expect("there is memory");
        cx.process().end(&mut cx.at, Kill::Asked);
        let made = self.family.with(&mut cx.at, |_, at| {
            ready.commit(at, |_| Ok::<_, Killed>(())).map(drop)
        });
        assert!(made.is_err(), "a killed maker has a child")
    }
    /// It fails at each place where it can before the commit, and leaves nothing.
    fn has_no_memory(&'static self, cx: &mut Cx<'_, S>) {
        let before = uses(cx);
        let mut all = Hoard::<S>::new(&mut cx.at, RAM);
        let fails = |cx: &mut Cx<'_, S>| match self.tries(cx) {
            Ok(()) => false,
            Err(NoFork::NoMemory) => true,
            Err(NoFork::TooMany) => unreachable!("there is no limit"),
            Err(NoFork::Killed(_)) => panic!("nobody ends the maker"),
        };
        let mut frames = 0;
        all.leave(&mut cx.at, Free::Apart(frames), Some(0), None);
        while fails(cx) {
            frames += 1;
            all.leave(&mut cx.at, Free::Apart(frames), Some(0), None);
            assert_eq!(uses(cx), before, "what is left with {frames} frames")
        }
        assert!(frames > 0, "it needs no memory");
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
        assert!(failed > 0, "it needs nothing of the heap");
        all.give_back(&mut cx.at);
        cx.breathe().expect("nobody ends the maker");
        assert_eq!(uses(cx), before, "what is left of all of them")
    }
    fn tries(&'static self, cx: &mut Cx<'_, S>) -> Result<(), NoFork> {
        let what = Bytes::new(&mut cx.at, &[7])?;
        let what = Description::of(cx, what)?;
        self.ready(cx, Child::Loads, what).map(drop)
    }
    /// The child is there, and then its load has no memory. Its maker hears that, and its own memory is all there.
    fn has_no_memory_to_load(&'static self, cx: &mut Cx<'_, S>) {
        let before = uses(cx);
        let child = self.child(cx, Child::WantsAPage);
        let mut all = Hoard::<S>::new(&mut cx.at, RAM);
        all.leave(&mut cx.at, Free::Apart(0), None, None);
        assert_eq!(Self::hears(cx, &child), Err(StartError::NoMemory));
        assert_eq!(ends(), [How::OutOfMemory], "as its maker hears it");
        all.give_back(&mut cx.at);
        drop(child);
        assert_eq!(uses(cx), before, "what is left of it")
    }
    /// The maker of two exits, and they go on. The first process does, and they go too.
    fn outlives(&'static self, cx: &mut Cx<'_, S>) {
        let maker = self.child(cx, Child::MakesTwo);
        assert_eq!(Self::hears(cx, &maker), Ok(()), "how it loaded");
        assert_eq!(Self::sees_its_end(cx, &maker), How::Exited);
        assert_eq!(ends(), [How::Exited], "only the maker has ended")
    }
    fn leaves(&'static self, cx: &mut Cx<'_, S>) {
        const TIMES: usize = 500;
        for _ in 0..TIMES {
            for (child, how) in [
                (Child::HasCode, Ok(())),
                (Child::Fails, Err(StartError::BadProgram)),
            ] {
                let child = self.launches(cx, child, LONG).expect("there is memory");
                assert_eq!(Self::hears(cx, &child), how, "how it loaded");
                Self::sees_its_end(cx, &child);
            }
        }
        assert_eq!(ends().len(), 2 * TIMES, "children")
    }
    fn sleeps(&self, cx: &mut Cx<'_, S>) {
        let end = self.never.wait(&mut cx.at, &cx.me, (), Until::default());
        assert!(end.is_err(), "it never comes")
    }
}
impl<S: Sys> Named for Nest<S> {
    const NAME: PersonalityName = NEST;
}
impl<S: Sys> Personality<S> for Nest<S> {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        Ok(self.roles(at, Does::Makes(Test::read(&what.payload)))?)
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
impl<S: Sys> ThreadRole<S> for Member<S> {
    fn load(&self, cx: &mut Cx<'_, S>, _: &Bytes<S>) -> Result<(), StartError> {
        USES.store(uses(cx), Relaxed);
        let Does::Is(child) = self.does else {
            return Ok(());
        };
        match child {
            Child::Looks(makers) => self.all.looks(cx, makers),
            Child::Fails => return Err(StartError::BadProgram),
            Child::NeverLoads => {
                WAITS.store(true, Relaxed);
                self.all.sleeps(cx)
            }
            Child::HasCode => return load_code(cx, &code(&[LEAVE])),
            Child::WantsAPage => return has_pages(cx, 1),
            Child::Loads | Child::Sleeps | Child::MakesTwo => {}
        }
        Ok(())
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        exits(cx)
    }
    /// Hardly anybody has code. Everybody else is in trouble at the first step, and then does all that it does.
    fn trouble(&self, cx: &mut Cx<'_, S>, _: Trouble) {
        let all = self.all;
        match self.does {
            Does::Makes(test) => match test {
                Test::HasNothingOfItsMakers => all.has_nothing_of_its_makers(cx),
                Test::Counts => all.counts(cx),
                Test::EndsOnce => all.ends_once(cx),
                Test::IsKilled => return all.is_killed(cx),
                Test::HasNoMemory => all.has_no_memory(cx),
                Test::HasNoMemoryToLoad => all.has_no_memory_to_load(cx),
                Test::Outlives => all.outlives(cx),
                Test::Leaves => all.leaves(cx),
            },
            Does::Is(child) => {
                STEPS.fetch_add(1, Relaxed);
                match child {
                    Child::Sleeps => return all.sleeps(cx),
                    Child::MakesTwo => drop([(); 2].map(|()| all.child(cx, Child::Sleeps))),
                    Child::Looks(_)
                    | Child::Loads
                    | Child::HasCode
                    | Child::Fails
                    | Child::NeverLoads
                    | Child::WantsAPage => {}
                }
            }
        }
        exits(cx)
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("nobody posts an alert")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
impl<S: Sys> ProcessRole<S> for Whole {
    fn ending(&self, _: &mut LastOut<'_, S>, end: End) {
        if self.is_child {
            ENDS.lock().expect("a panic ends the process").push(end)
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

/// The first process does this one, and has the machine for itself.
fn does(test: Test, cpus: u32) {
    let (mut host, mut slow) = (boots(cpus), Slow::new(PAGE));
    has_done(&mut host, &mut slow, test);
    stop(host)
}
fn boots(cpus: u32) -> Host {
    let mut host = boot_with(cpus, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Nest::new()))
    });
    host.stop_the_clock();
    host
}
fn has_done(host: &mut Host, slow: &mut Slow, test: Test) {
    let end = match test {
        Test::IsKilled => KILLED,
        Test::HasNothingOfItsMakers
        | Test::Counts
        | Test::EndsOnce
        | Test::HasNoMemory
        | Test::HasNoMemoryToLoad
        | Test::Outlives
        | Test::Leaves => EXITED,
    };
    slow.news.clear();
    launch_as(host, NEST, 1, [0; 3], &test.payload());
    slow.serve(host, |_, _| ());
    assert_eq!(slow.news.last(), Some(&(1, end)), "how it ended")
}
/// Its maker has a page, a CPU that it keeps to, and a container. Of all that the child gets only the last two.
#[test]
fn an_inside_launch_begins_empty() {
    alone("an_inside_launch_begins_empty", || {
        does(Test::HasNothingOfItsMakers, 2)
    })
}
/// From before the copy until the load is over, however the kernel got the bytes.
#[test]
fn a_description_counts_for_the_container() {
    alone("a_description_counts_for_the_container", || {
        does(Test::Counts, 1)
    })
}
#[test]
fn an_inside_launch_ends_once() {
    alone("an_inside_launch_ends_once", || does(Test::EndsOnce, 1))
}
#[test]
fn a_killed_maker_has_no_child() {
    alone("a_killed_maker_has_no_child", || {
        does(Test::IsKilled, 1);
        assert_eq!(GONE.load(Relaxed), 1, "roles gone");
        assert_eq!(ends(), [], "nobody ever saw it")
    })
}
#[test]
fn an_inside_launch_without_memory_leaves_nothing() {
    alone("an_inside_launch_without_memory_leaves_nothing", || {
        does(Test::HasNoMemory, 1)
    })
}
#[test]
fn an_inside_load_without_memory_says_so() {
    alone("an_inside_load_without_memory_says_so", || {
        does(Test::HasNoMemoryToLoad, 1)
    })
}
#[test]
fn an_inside_launch_outlives_its_maker() {
    alone("an_inside_launch_outlives_its_maker", || {
        does(Test::Outlives, 1);
        assert_eq!(ends(), [How::Killed; 2], "and goes with the first process")
    })
}
/// Half of them load, and half of them fail. As much is out after 2,000 as after 1,000.
#[test]
fn inside_launches_leave_nothing() {
    alone("inside_launches_leave_nothing", || {
        let (mut host, mut slow) = (boots(1), Slow::new(PAGE));
        let has = [(); 2].map(|()| {
            has_done(&mut host, &mut slow, Test::Leaves);
            host.out()
        });
        assert_eq!(has[0], has[1], "what is out after 1,000 and after 2,000");
        stop(host)
    })
}
