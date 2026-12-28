//! A personality that has nothing but Linux's family and Linux's signals. `family.rs` and `signal/state.rs` of
//! `carrick-guest-linux` are compiled in here by their paths. So the scenarios run the very code that a real program's `fork`,
//! `wait4`, `kill` and exit run, and only what is around it is the model's.
use super::{
    about::Memory,
    linux_family::{Families, Found, Got, Member, NotNow, Unborn, Wants},
    machine::first_program,
    platform::top,
    signal::{Nth, To},
};
use crate::*;
use carrick_arch::Pages;
use carrick_linux_abi::{ExitCode, Pid, Signal, Status, WaitOptions, Whom};
use carrick_mem::{Bytes, Goes, NoMemory, Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{
    Alerts, At, Drain, Ended, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top, Until,
};
use carrick_wire::{End, PersonalityName, StartError, Ticks};
use std::{any::Any, cell::RefCell};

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
}
/// Whoever ends in `f` does everything but the last part.
pub fn put_off(f: impl FnOnce()) -> Vec<Leaves> {
    PUT_OFF.set(Some(Vec::new()));
    f();
    PUT_OFF.take().expect("only one at a time puts them off")
}

pub struct Kin<S: Sys> {
    families: Families<S>,
    /// A new thread is committed under this. No scenario about threads asks for their numbers.
    threads: Locked<Nothing, FamilyL, S>,
    never: Gate<Nothing, ObjectL, S>,
    roles: Pool<Its<S>>,
}
struct Nothing;
impl State for Nothing {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "what never comes";
    fn ready(&self, _: &(), (): &()) -> bool {
        false
    }
    fn take(&mut self, _: &(), (): &()) {}
}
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

pub fn add<S: Sys>(kinds: &mut Kinds<S>, at: &mut At<'_, Top>) -> Result<(), NoMemory> {
    let kin = Kin {
        families: Families::new(),
        threads: Locked::new(Nothing),
        never: Gate::new(Nothing),
        roles: Pool::new::<S>(),
    };
    kinds.add(at, kin)
}
/// The first process of a container of its own.
pub fn launch<S: Sys>(kernel: &'static Kernel<S>, program: Program<S>) -> Ref<Process<S>> {
    let at = &mut top();
    let twice = first_program().set(program);
    assert!(twice.is_ok(), "there is one launch in each order");
    let what = Launch {
        personality: KIN,
        payload: Bytes::new(at, &[])
            .and_then(|payload| payload.share(at))
            .expect("there is memory"),
        stdio: [None, None, None],
        image: None,
    };
    kernel.launch(at, what).expect("nobody stops it")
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
    /// As `vfork` asks.
    pub fn lend<'a>(&self, cx: &mut Cx<'a, S>, program: Program<S>) -> Ready<'a, S> {
        self.shares(cx, Maker::Waits, program)
    }
    /// The child is in this process's memory.
    pub fn shares<'a>(
        &self,
        cx: &mut Cx<'a, S>,
        maker: Maker,
        program: Program<S>,
    ) -> Ready<'a, S> {
        let child = self.member.expects(
            &mut cx.at,
            Nth::FIRST,
            Some(Signal::SIGCHLD),
            Memory::Shared,
        );
        let child = child.ok().expect("there is memory");
        let roles = self.kin.roles(&mut cx.at, child.member().clone(), program);
        let ready = cx
            .lend(roles.expect("there is memory"), maker, |_, _| ())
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
        let roles = (self.kin).roles_of(&mut cx.at, self.member.clone(), program, Of::ASibling);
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
    /// Only a kill ends this.
    pub fn sleeps(&self, cx: &mut Cx<'_, S>) {
        let never = &self.kin.never;
        let killed = never.wait(&mut cx.at, &cx.me, (), Until::default());
        assert!(matches!(killed, Err(Ended::Killed(_))), "nothing comes")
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
    assert!(sent.is_ok(), "SIGQUIT stops nobody")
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
    its.expect("it lives, and has a thread")
}
impl<S: Sys> Kin<S> {
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        member: Ref<Member<S>>,
        program: Program<S>,
    ) -> Result<Roles<S>, NoMemory> {
        self.roles_of(at, member, program, Of::AProcess)
    }
    fn roles_of(
        &'static self,
        at: &mut At<'_, Top>,
        member: Ref<Member<S>>,
        program: Program<S>,
        of: Of,
    ) -> Result<Roles<S>, NoMemory> {
        let its = Its {
            kin: self,
            member,
            program,
            of,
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
        let program = first_program().get().expect("`launch` set it");
        let member = self.families.first(at)?;
        let roles = self.roles(at, member.clone(), *program)?;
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
    fn load(&self, _: &mut Cx<'_, S>, _: &Launch<S>) -> Result<(), StartError> {
        Ok(())
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let not_told = cx.process().not_told(&mut cx.at.lend());
        assert!(not_told.is_none(), "a process ends, and its thread goes on");
        (self.program)(cx, self)
    }
    fn trouble(&self, _: &mut Cx<'_, S>, t: Trouble) {
        unreachable!("no program here makes a mistake: {t:?}")
    }
    /// As `look` in `signal.rs`.
    fn attention(&self, cx: &mut Cx<'_, S>, _: Alerts) {
        let process = cx.process();
        self.member.signals.takes(&mut cx.at, Nth::FIRST, process);
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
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
                        runs_where(&self.member, self.member.pid()),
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
