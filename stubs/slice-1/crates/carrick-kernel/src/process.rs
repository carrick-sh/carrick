//! Processes: who is in one, and how it ends (LEAVE).
use crate::{ActiveSpace, Kernel, Launch, ProcessRole, ThisCpu, Thread, ThreadId};
use carrick_mem::{Pooled, Ref, Space, Sys};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Level, Locked, MembersL, ObjectL, State, Top, Until,
};
use carrick_wire::{End, How, StartError};
use core::marker::PhantomData;

pub struct Process<S: Sys> {
    members: Gate<Members<S>, MembersL, S>,
    space: Locked<CurrentSpace<S>, ObjectL, S>,
    role: Ref<dyn ProcessRole<S>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Open,
    Narrowing(ThreadId),
    Ending(End),
    Closed(End),
}

impl<S: Sys> Pooled for Process<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        todo!()
    }
}
impl<S: Sys> Process<S> {
    /// Anyone who has a `Ref` may. The first one wins, and its code is 0.
    pub fn end<H: Level>(&self, at: &mut At<'_, H>, how: How) {
        self.members.with(at, |members, at| todo!())
    }
    /// Ends every other thread, and returns once they have gone. Fails if the process is ending.
    pub fn narrow(&self, at: &mut At<'_, Top>, me: &Current<'_, S>) -> Result<Sole, Ended> {
        todo!()
    }
    /// The process's space, this CPU's and this thread's own change together. The token can't sleep,
    /// so nothing sees one without the others. `s` must come from this process's own `narrow`.
    pub fn commit_space(
        &self,
        s: &Sole,
        at: &mut At<'_, Drain>,
        cpu: &ThisCpu<S>,
        mine: &mut ActiveSpace<S>,
        new: Ref<Space<S>>,
    ) -> OldSpace<S> {
        todo!()
    }
    pub fn reopen(&self, s: Sole, at: &mut At<'_, Top>) {
        todo!()
    }
    /// Waits until it has loaded, or never will.
    pub fn loaded(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Result<(), StartError>, Ended> {
        todo!()
    }
    /// Waits until the last thread has left.
    pub fn closed(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<End, Ended> {
        todo!()
    }
}

impl<S: Sys> Kernel<S> {
    /// The only way to start a program that no program of its own kind started. Returns before the
    /// program has loaded.
    pub fn launch(
        &'static self,
        at: &mut At<'_, Top>,
        what: Launch<S>,
    ) -> Result<Ref<Process<S>>, StartError> {
        todo!()
    }
}

/// The only record of who is in a process. A thread is on it until its very last act.
pub(crate) struct Members<S: Sys> {
    phase: Phase,
    /// How the load went, once it is over.
    loaded: Option<Result<(), StartError>>,
    threads: PhantomData<Ref<Thread<S>>>,
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum MembersWant {
    Loaded,
    Sole(ThreadId),
    Closed,
}
pub(crate) enum MembersGot {
    Loaded(Result<(), StartError>),
    Sole(Sole),
    Closed(End),
}
impl<S: Sys> State for Members<S> {
    type Want = MembersWant;
    type Got = MembersGot;
    const NAME: &'static str = "the members of a process";
    fn ready(&self, want: &MembersWant) -> bool {
        todo!()
    }
    fn take(&mut self, want: &MembersWant) -> MembersGot {
        todo!()
    }
}

struct CurrentSpace<S: Sys>(Option<Ref<Space<S>>>);
impl<S: Sys> carrick_sync::Law for CurrentSpace<S> {
    /// Nothing waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Proof that its thread is the only one left. Spend it with [`Process::reopen`].
#[must_use]
pub struct Sole(ThreadId);

/// What `exec` or an exit has let go of. A vfork parent may be waiting for it.
#[must_use = "a dropped `OldSpace` stops a test build: call `release`"]
pub struct OldSpace<S: Sys> {
    space: Ref<Space<S>>,
    loan: Option<Loan<S>>,
}
impl<S: Sys> OldSpace<S> {
    /// The last thread out calls it at a drain point.
    pub fn release<H: Level>(self, at: &mut At<'_, H>) {
        if let Some(loan) = self.loan {
            loan.release(at)
        }
    }
}

/// A vfork child's use of its parent's space. The parent waits until it is given back.
#[must_use = "a dropped `Loan` stops a test build: call `release`"]
pub struct Loan<S: Sys> {
    lender: Ref<Process<S>>,
}
impl<S: Sys> Loan<S> {
    /// The parent goes on.
    pub fn release<H: Level>(self, at: &mut At<'_, H>) {
        self.lender.members.with(at, |members, at| todo!())
    }
}

/// The last thread out, after the process has let go of its space.
pub struct LastOut<'a, S: Sys> {
    at: At<'a, Top>,
    process: &'a Process<S>,
}
impl<S: Sys> LastOut<'_, S> {
    /// Good for any spinlock.
    pub fn at(&mut self) -> At<'_, Drain> {
        self.at.lend()
    }
}
