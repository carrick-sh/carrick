//! A personality that has nothing but Linux's family and Linux's signals. `family.rs` and `signal/state.rs` of
//! `carrick-guest-linux` are compiled in here by their paths. So the scenarios run the very code that a real program's `fork`,
//! `wait4`, `kill` and exit run, and only what is around it is the model's.
use super::{
    about::Memory,
    linux_family::{
        self, Called, Families, Found, Got, HasStood, Look, Member, NotNow, Unborn, Wants,
    },
    machine::{
        beside, first_program, has_been_told, has_come_to, join_all, join_the_last, kernel,
        nothing_is_left, run_all, run_the_first, start, starts_with, waits_until, waits_until_told,
    },
    platform::{Loom, top},
    signal::{ItsTimer, Next, Nth, To},
};
use carrick_arch::Pages;
use carrick_kernel::*;
use carrick_linux_abi::{ExitCode, FromArg, MaskChange, Pid, Signal, Status, WaitOptions, Whom};
use carrick_mem::{Bytes, Goes, Pool, Pooled, Ref, Sys, TakeError, as_dyn};
use carrick_sync::{Alerts, At, Drain, FamilyL, Killed, Law, Level, Locked, Top};
use carrick_wire::{End, PersonalityName, StartError, Ticks};
use std::{
    any::Any,
    cell::{Cell, RefCell},
    sync::atomic::{AtomicU32, Ordering},
};

const KIN: PersonalityName = PersonalityName::of(b"kin");

/// What a program does: its only call. It makes that again and again, until its process ends.
pub type Program<S> = fn(&mut Cx<'_, S>, &Its<S>);
/// One that has nothing left to do.
pub fn leaves<S: Sys>(cx: &mut Cx<'_, S>, _: &Its<S>) {
    leaves_with(cx, 0)
}
/// It ends with this code, for whoever waits for it.
pub fn leaves_with<S: Sys>(cx: &mut Cx<'_, S>, code: u32) {
    cx.end_process(Status::Exited(ExitCode::new(code).expect("a small one")).into())
}

/// Each has used something else, so that a sum says who is in it, and how often.
pub fn used_by(who: Pid) -> Spent {
    let never = HowOften(0);
    Spent {
        usage: Usage {
            time: Used {
                program: Ticks(0),
                kernel: Ticks(0),
            },
            faults: HowOften(1 << who.get()),
            switches: Switches {
                slept: never,
                gave_way: never,
            },
        },
        most: Pages(0),
    }
}
/// Somebody has ended this program's process, and it's still in its call.
pub fn knows_of_its_end<S: Sys>(cx: &Cx<'_, S>) {
    let alive = cx.me.word().alive().is_ok();
    assert!(
        !alive,
        "a process was ended, and its thread hasn't heard of it"
    )
}

type Later = dyn FnOnce(&mut At<'_, Drain>);
/// The last part of an exit: its family hears of it.
pub struct Leaves {
    pub now: Box<Later>,
    /// Its objects, which are gone only once somebody has dropped this too.
    pub rest: Box<dyn Any>,
}
std::thread_local! {
    /// Those that are put off, in the order in which they would have come.
    static PUT_OFF: RefCell<Option<Vec<Leaves>>> = const { RefCell::new(None) };
    /// Whether each thread leaves its process as in every real exit. In the other scenarios one end of a process is all, or they do it by hand.
    static THREADS_LEAVE: Cell<bool> = const { Cell::new(false) };
    /// So one that isn't the first says with this step that it's on its way out, and waits there until somebody tells it to look.
    pub static LEAVES_ONCE_TOLD: Cell<Option<u32>> = const { Cell::new(None) };
    /// One that isn't the first leaves by itself. It says so with the first step, and goes on as somebody has made the second one.
    pub static LEAVES_AFTER: Cell<Option<(u32, u32)>> = const { Cell::new(None) };
    /// A thread has heard on its way out that it stood.
    pub static HAS_STOOD: Cell<bool> = const { Cell::new(false) };
}
/// Whoever ends in `f` does everything but the last part.
pub fn put_off(f: impl FnOnce()) -> Vec<Leaves> {
    PUT_OFF.set(Some(Vec::new()));
    f();
    PUT_OFF.take().expect("only one at a time puts them off")
}
/// Whoever has started runs to the end on another CPU, and everybody whom it starts. Each has only its family still to leave.
pub fn all_but_leave<const SHIPS: bool>() -> Vec<Leaves> {
    put_off(|| {
        beside::<SHIPS>(run_all::<SHIPS>);
        join_the_last::<SHIPS>()
    })
}
/// Here and now.
pub fn leaves_now(Leaves { now, rest }: Leaves) -> Box<dyn Any> {
    now(&mut top().lend());
    rest
}
/// As `wait4` waits without any options.
pub fn usual() -> WaitOptions {
    WaitOptions::from_arg(0).expect("no option")
}

pub struct Kin<S: Sys> {
    families: Families<S>,
    /// A new thread is committed under this. No scenario here asks for a thread's number.
    threads: Locked<Nothing, FamilyL, S>,
    roles: Pool<Its<S>>,
}
struct Nothing;
impl Law for Nothing {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What the personality keeps for a process, and for its thread.
pub struct Its<S: Sys> {
    kin: &'static Kin<S>,
    member: Ref<Member<S>>,
    program: Program<S>,
    of: Of,
    /// Who this thread is, as far as anybody asks.
    called: Called<S>,
    calls: AtomicU32,
}
/// Whose roles these are.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Of {
    /// Of a process and its first thread.
    AProcess,
    /// Of one more thread, which may go long before its process.
    ASibling,
}
impl<S: Sys> Pooled for Its<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if self.of == Of::AProcess {
            Member::never_ran(&self.member, at)
        }
    }
}

pub fn add<S: Sys>(kinds: &mut Kinds<S>, at: &mut At<'_, Top>) -> Result<(), TakeError> {
    let kin = Kin {
        families: Families::new(kinds.rests()),
        threads: Locked::new(Nothing),
        roles: Pool::new::<S>(),
    };
    kinds.add(at, kin)
}
/// The first process of a container of its own.
pub fn launch<S: Sys>(kernel: &'static Kernel<S>, program: Program<S>) -> Ref<Process<S>> {
    let at = &mut top();
    starts_with::<S>(program);
    let what = Launch {
        payload: Bytes::new(at, &[])
            .and_then(|payload| payload.share(at))
            .expect("there is memory"),
        stdio: [None, None, None],
        image: None,
        most_threads: None,
    };
    kernel.launch(at, KIN, what).expect("nobody stops it")
}

/// Runs `first` as process 1, to its end and to everybody else's.
pub fn runs<const SHIPS: bool>(first: Program<Loom<SHIPS>>) {
    THREADS_LEAVE.set(false);
    runs_all(first)
}
/// The same, and each thread takes its signals and leaves under its own name.
pub fn runs_with_threads<const SHIPS: bool>(first: Program<Loom<SHIPS>>) {
    LEAVES_ONCE_TOLD.set(None);
    LEAVES_AFTER.set(None);
    THREADS_LEAVE.set(true);
    runs_all(first)
}
fn runs_all<const SHIPS: bool>(first: Program<Loom<SHIPS>>) {
    start::<SHIPS>(add);
    let first = launch(kernel::<SHIPS>(), first);
    run_the_first::<SHIPS>();
    join_all::<SHIPS>();
    run_all::<SHIPS>();
    drop(first);
    nothing_is_left::<SHIPS>()
}
/// So this signal waits from now on, and its children's do too.
pub fn holds_back<const SHIPS: bool>(
    cx: &mut Cx<'_, Loom<SHIPS>>,
    its: &Its<Loom<SHIPS>>,
    signal: Signal,
) {
    let (change, thread) = ((MaskChange::Block, signal.into()), cx.thread().clone());
    (its.member().signals).changes_mask(&mut cx.at, Nth::FIRST, Some(change), &thread);
}
/// A child with all that its commit needs.
pub struct Ready<'a, S: Sys> {
    ready: ForkReady<'a, S>,
    child: Unborn<S>,
}
impl<S: Sys> Its<S> {
    pub fn member(&self) -> &Ref<Member<S>> {
        &self.member
    }
    pub fn called(&self) -> &Called<S> {
        &self.called
    }
    /// How many calls this thread has made before this one, if its program asks at each.
    pub fn calls_before(&self) -> u32 {
        self.calls.fetch_add(1, Ordering::Relaxed)
    }
    /// As `fork` asks.
    pub fn fork<'a>(&self, cx: &mut Cx<'a, S>, program: Program<S>) -> Ready<'a, S> {
        self.copies(cx, Maker::GoesOn, program)
    }
    /// The same as another thread of this process does, at once.
    pub fn forks_as(&self, cx: &mut Cx<'_, S>, by: Nth, program: Program<S>) -> Pid {
        let Ready { ready, child } = self.copies_as(cx, by, Maker::GoesOn, program);
        let child = self.member.commit(&mut cx.at, ready, child, by);
        child.expect("nobody ends it")
    }
    /// The child has a copy of the memory.
    pub fn copies<'a>(
        &self,
        cx: &mut Cx<'a, S>,
        maker: Maker,
        program: Program<S>,
    ) -> Ready<'a, S> {
        self.copies_as(cx, Nth::FIRST, maker, program)
    }
    fn copies_as<'a>(
        &self,
        cx: &mut Cx<'a, S>,
        by: Nth,
        maker: Maker,
        program: Program<S>,
    ) -> Ready<'a, S> {
        let sends = Some(Signal::SIGCHLD);
        let child = (self.member).expects(&mut cx.at, by, sends, Memory::Copied);
        let child = child.ok().expect("there is memory");
        let roles = self.kin.roles(&mut cx.at, child.member().clone(), program);
        let roles = roles.expect("there is memory");
        let ready = cx
            .fork_with(roles, |_| Goes::Too, maker, |_, _| (), |_| ())
            .ok();
        let ready = ready.expect("there is memory");
        Ready { ready, child }
    }
    pub fn commit(&self, at: &mut At<'_, Top>, child: Ready<'_, S>) -> Result<Pid, NotNow> {
        let Ready { ready, child } = child;
        self.member.commit(at, ready, child, Nth::FIRST)
    }
    /// Both at once, for whoever is alone.
    pub fn forks(&self, cx: &mut Cx<'_, S>, program: Program<S>) -> Pid {
        let child = self.fork(cx, program);
        self.commit(&mut cx.at, child).expect("nobody ends it")
    }
    /// Another thread with all that its commit needs.
    pub fn sibling<'a>(&self, cx: &mut Cx<'a, S>, program: Program<S>) -> SiblingReady<'a, S> {
        self.sibling_called(cx, program, Called::as_the_first(self.member.pid()))
    }
    /// The same under a name of its own.
    pub fn sibling_called<'a>(
        &self,
        cx: &mut Cx<'a, S>,
        program: Program<S>,
        called: Called<S>,
    ) -> SiblingReady<'a, S> {
        let member = self.member.clone();
        let roles = (self.kin).roles_of(&mut cx.at, member, program, (Of::ASibling, called));
        let role = roles.expect("there is memory").thread;
        let ready = cx.sibling(role, |_, _| ());
        ready.expect("there is memory")
    }
    pub fn adds(
        &self,
        cx: &mut Cx<'_, S>,
        ready: SiblingReady<'_, S>,
    ) -> Result<Ref<Thread<S>>, Killed> {
        let threads = &self.kin.threads;
        threads.with(&mut cx.at, |_, at| ready.commit(at, |_| Ok(())))
    }
    /// Both at once, for whoever is alone.
    pub fn gets_a_sibling(&self, cx: &mut Cx<'_, S>, program: Program<S>) -> Ref<Thread<S>> {
        let ready = self.sibling(cx, program);
        self.adds(cx, ready).expect("nobody ends it")
    }
    /// As `wait4` and `waitid` wait.
    pub fn waits(&self, cx: &mut Cx<'_, S>, whom: Whom, how: WaitOptions) -> Got {
        waits_as(&self.member, cx, whom, how)
    }
}
/// The same for another process of the family. The thread that asks does it for that one.
pub fn waits_as<S: Sys>(who: &Member<S>, cx: &mut Cx<'_, S>, whom: Whom, how: WaitOptions) -> Got {
    waits_by(who, cx, Nth::FIRST, whom, how)
}
/// And for this thread of it.
pub fn waits_by<S: Sys>(
    who: &Member<S>,
    cx: &mut Cx<'_, S>,
    by: Nth,
    whom: Whom,
    how: WaitOptions,
) -> Got {
    let got = who.waits(&mut cx.at, &cx.me, Wants { whom, how, by });
    got.unwrap_or_else(|_| panic!("somebody ends whoever waits here"))
}
/// Kills everybody in the family that `member` is in, in one hold.
pub fn end_all<S: Sys>(member: &Member<S>, at: &mut At<'_, Top>) {
    member.means(at, Whom::OwnGroup, |at, _, found| {
        if let Found::Lives { process, .. } = found {
            process.expect("it has a thread").end(at, Kill::Asked)
        }
    });
}
/// As `kill` sends SIGQUIT to everybody in the group that `member` is in, with the kernel's own call. Each takes it itself.
pub fn quit_all<S: Sys>(member: &Member<S>, at: &mut At<'_, Top>) {
    let sent = member.send_to(at, Whom::OwnGroup, Some(Signal::SIGQUIT), To::Many);
    assert_eq!(sent, Ok(true), "it's in its own group");
}
/// The one with this number, which lives.
pub fn who_is<S: Sys>(member: &Member<S>, pid: Pid) -> Ref<Member<S>> {
    let mut its = None;
    member.means(&mut top(), Whom::One(pid), |_, _, found| {
        if let Found::Lives { member, .. } = found {
            its = Some(member.clone())
        }
    });
    its.expect("it lives")
}
/// Where the one with this number runs, which lives.
pub fn runs_where<S: Sys>(member: &Member<S>, pid: Pid) -> Forked<S> {
    may_run_where(member, pid).expect("it lives, and has a thread")
}
/// `None` if its last thread has left.
fn may_run_where<S: Sys>(member: &Member<S>, pid: Pid) -> Option<Forked<S>> {
    let mut its = None;
    member.means(&mut top(), Whom::One(pid), |at, _, found| {
        if let Found::Lives { member, process } = found
            && let (Some(process), Some(thread)) = (process, member.signals.first_thread(at))
        {
            its = Some(Forked {
                process: process.clone(),
                thread,
            });
        }
    });
    its
}
impl<S: Sys> Kin<S> {
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        member: Ref<Member<S>>,
        program: Program<S>,
    ) -> Result<Roles<S>, TakeError> {
        let called = Called::as_the_first(member.pid());
        self.roles_of(at, member, program, (Of::AProcess, called))
    }
    fn roles_of(
        &'static self,
        at: &mut At<'_, Top>,
        member: Ref<Member<S>>,
        program: Program<S>,
        (of, called): (Of, Called<S>),
    ) -> Result<Roles<S>, TakeError> {
        let its = Its {
            kin: self,
            member,
            program,
            of,
            called,
            calls: AtomicU32::new(0),
        };
        let its = Ref::new(at, &self.roles, its)?;
        Ok(Roles {
            process: as_dyn!(its.clone(), dyn ProcessRole<S>),
            thread: as_dyn!(its, dyn ThreadRole<S>),
        })
    }
}

impl<S: Sys> Named for Kin<S> {
    const NAME: PersonalityName = KIN;
}
impl<S: Sys> Personality<S> for Kin<S> {
    fn admit(&'static self, at: &mut At<'_, Top>, _: &Launch<S>) -> Result<Roles<S>, StartError> {
        let member = self.families.first(at)?;
        let roles = self.roles(at, member.clone(), first_program::<S, Program<S>>())?;
        Member::begins(&member, at);
        Ok(roles)
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        unreachable!("the idle check doesn't run here")
    }
}
impl<S: Sys> ThreadRole<S> for Its<S> {
    fn begins(&self, cx: &mut Cx<'_, S>) {
        let (process, thread) = (cx.process().clone(), cx.thread().clone());
        (self.member).runs_on(&mut cx.at, Forked { process, thread })
    }
    fn load(&self, _: &mut Cx<'_, S>, _: &Bytes<S>) -> Result<(), StartError> {
        Ok(())
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        has_been_told(cx);
        (self.program)(cx, self)
    }
    fn trouble(&self, _: &mut Cx<'_, S>, t: Trouble) {
        unreachable!("no program here makes a mistake: {t:?}")
    }
    /// As `next_on_the_way_out` in `signal.rs`. A handler is only taken here.
    fn attention(&self, cx: &mut Cx<'_, S>, _: Alerts) {
        let (nth, member) = (self.called.nth(), &self.member);
        // Whoever is killed goes, and so does one whose signal ends the process.
        let its = ItsTimer {
            kernel: cx.kernel(),
            member,
        };
        let looks = |at: &mut At<'_, Top>, process: &Process<S>, _: &Thread<S>| match member
            .signals
            .takes(at, nth, process, &its)
        {
            Next::Nothing | Next::Ends(_) | Next::Runs(_) => Look::Got(()),
            Next::Stops => Look::Stops,
            Next::HasToStand => Look::HasToStand,
            Next::Stands => Look::Stands,
        };
        if let Ok(((), HasStood::Yes)) = member.stands_or_goes_on(cx, nth, looks) {
            HAS_STOOD.set(true)
        }
    }
    /// As `ending` in `linux.rs`.
    fn ending(&self, exiting: &mut Exiting<'_, S>) {
        if !THREADS_LEAVE.get() {
            return;
        }
        let who = |exiting: &mut Exiting<'_, S>| match exiting.its_process_ends() {
            true => linux_family::Goes::ItsProcess,
            false => linux_family::Goes::ItAlone,
        };
        let (member, called) = (&self.member, &self.called);
        if let Some(step) = LEAVES_ONCE_TOLD.get().filter(|_| self.of == Of::ASibling) {
            has_come_to::<S>(step);
            let mut its = None;
            member.means(&mut top(), Whom::One(member.pid()), |at, _, _| {
                its = member.signals.thread_of(at, called.nth())
            });
            waits_until_told(&its.expect("it's still there"))
        }
        if let Some((says, waits)) = LEAVES_AFTER.get()
            && self.of == Of::ASibling
            && !exiting.its_process_ends()
        {
            has_come_to::<S>(says);
            waits_until::<S>(waits)
        }
        member.takes_no_more(&mut exiting.at(), called.nth());
        let goes = who(exiting);
        let mut place = exiting.place();
        while let Err(before) =
            member.thread_goes_with(&mut exiting.at(), called, goes, &mut place, |_| ())
        {
            while !member.sorts(&mut exiting.at(), before) {}
        }
        while !member.sorts(&mut exiting.at(), called.row()) {}
    }
}
impl<S: Sys> ProcessRole<S> for Its<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, end: End) {
        let how = Status::try_from(end).expect("it ends as a Linux process does");
        self.member
            .has_used(&mut last.at(), used_by(self.member.pid()));
        let member = self.member.clone();
        let leaves = move |at: &mut At<'_, Drain>| while !member.leaves(at, how) {};
        let now = PUT_OFF.with_borrow_mut(|all| match all {
            Some(all) => {
                all.push(Leaves {
                    now: Box::new(leaves),
                    rest: Box::new((
                        self.member.clone(),
                        may_run_where(&self.member, self.member.pid()),
                    )),
                });
                None
            }
            None => Some(leaves),
        });
        if let Some(leaves) = now {
            leaves(&mut last.at())
        }
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {
        unreachable!("nobody here is asked")
    }
    fn oom_weight(&self) -> u8 {
        unreachable!("memory doesn't run out here")
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        unreachable!("the idle check doesn't run here")
    }
    fn describe(&self, _: &mut StallReport) {
        unreachable!("the idle check doesn't run here")
    }
}
