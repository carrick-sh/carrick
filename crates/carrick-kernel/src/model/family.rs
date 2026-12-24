//! A personality that has nothing but Linux's family. `family.rs` of `carrick-guest-linux` is compiled in here by its path. So
//! the scenarios run the very code that a real program's `fork`, `wait4` and exit run, and only what is around it is the
//! model's.
use super::{
    linux_family::{Families, Found, Got, Member, Unborn, Wants},
    machine::first_program,
    platform::top,
};
use crate::*;
use carrick_linux_abi::{ExitCode, FromArg, Pid, Signal, Status, WaitOptions, Whom};
use carrick_mem::{Bytes, NoMemory, Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{Alerts, At, Drain, Killed, Top};
use carrick_wire::{End, PersonalityName, StartError};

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

pub struct Kin<S: Sys> {
    families: Families<S>,
    roles: Pool<Its<S>>,
}
/// What the personality keeps for a process, and for its thread.
pub struct Its<S: Sys> {
    kin: &'static Kin<S>,
    member: Ref<Member<S>>,
    program: Program<S>,
}
impl<S: Sys> Pooled for Its<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        Member::never_ran(&self.member, at)
    }
}

pub fn add<S: Sys>(kinds: &mut Kinds<S>, at: &mut At<'_, Top>) -> Result<(), NoMemory> {
    let kin = Kin {
        families: Families::new(),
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
        payload: Bytes::new(at, &[]).expect("there is memory"),
        stdio: [None, None, None],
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
        let child = self.member.expects(&mut cx.at, Some(Signal::SIGCHLD));
        let child = child.ok().expect("there is memory");
        let roles = self.kin.roles(&mut cx.at, child.member().clone(), program);
        let ready = cx.fork(roles.expect("there is memory"), |_| ()).ok();
        let ready = ready.expect("there is memory");
        Ready { ready, child }
    }
    pub fn commit(&self, at: &mut At<'_, Top>, child: Ready<'_, S>) -> Result<Pid, Killed> {
        let Ready { ready, child } = child;
        self.member.commit(at, ready, child)
    }
    /// As `wait4` does without any options. `None` is ECHILD.
    pub fn waits(&self, cx: &mut Cx<'_, S>, whom: Whom) -> Option<(Pid, Status)> {
        let how = WaitOptions::from_arg(0).expect("no option is wrong");
        let got = (self.member).waits(&mut cx.at, &cx.me, Wants { whom, how });
        match got.ok().expect("nobody ends whoever waits here") {
            Got::Child(pid, how) => Some((pid, how)),
            Got::Nobody => None,
            Got::NotYet => panic!("a wait without WNOHANG hears \"not yet\""),
        }
    }
}
/// Kills everybody in the family that `member` is in, in one hold.
pub fn end_all<S: Sys>(member: &Member<S>, at: &mut At<'_, Top>) {
    member.means(at, Whom::OwnGroup, |at, _, found| {
        if let Found::Lives { runs, .. } = found {
            runs.expect("it has a thread").process.end(at, Kill::Asked)
        }
    });
}
/// The one with this number, which lives.
pub fn process_of<S: Sys>(member: &Member<S>, pid: Pid) -> Ref<Process<S>> {
    let mut its = None;
    member.means(&mut top(), Whom::One(pid), |_, _, found| {
        if let Found::Lives { runs, .. } = found {
            its = runs.map(|runs| runs.process.clone())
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
        let its = Its {
            kin: self,
            member,
            program,
        };
        let its = Ref::new(at, &self.roles, its)?;
        Ok(Roles {
            process: as_dyn!(its.clone(), dyn ProcessRole<S>),
            thread: as_dyn!(its, dyn ThreadRole<S>),
        })
    }
}

impl<S: Sys> Personality<S> for Kin<S> {
    fn name(&self) -> PersonalityName {
        KIN
    }
    fn admit(&'static self, at: &mut At<'_, Top>, _: &Launch<S>) -> Result<Roles<S>, StartError> {
        let program = first_program().get().expect("`launch` set it");
        let member = self.families.first(at)?;
        let roles = self.roles(at, member.clone(), *program)?;
        Member::begins(&member, at);
        Ok(roles)
    }
    fn load(&self, _: &mut Cx<'_, S>, _: &Launch<S>) -> Result<(), StartError> {
        Ok(())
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
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let not_told = cx.process().not_told(&mut cx.at.lend());
        assert!(not_told.is_none(), "a process ends, and its thread goes on");
        (self.program)(cx, self)
    }
    fn trouble(&self, _: &mut Cx<'_, S>, t: Trouble) {
        unreachable!("no program here makes a mistake: {t:?}")
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("nobody here sends a signal")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
impl<S: Sys> ProcessRole<S> for Its<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, end: End) {
        let how = Status::try_from(end).expect("it ends as a Linux process does");
        self.member.leaves(&mut last.at(), how)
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
