//! Processes: who is in one, and how it ends (LEAVE).
use crate::{Kernel, Launch, ProcessRole, StartError, ThisCpu, Thread, ThreadId};
use carrick_mem::{Ref, Space, Sys};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Level, Locked, MembersL, ObjectL, State, Top, Until,
};
use carrick_wire::{End, How};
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

impl<S: Sys> Process<S> {
    pub(crate) fn current_space<H: Level>(&self, at: &mut At<'_, H>) -> Ref<Space<S>> {
        self.space.with(at, |now, _| {
            now.0.clone().expect("a running thread has one")
        })
    }
    /// Anyone who has a `Ref` may. The first one wins, and its code is 0.
    pub fn end<H: Level>(&self, at: &mut At<'_, H>, how: How) {
        const { assert!(H::RANK < MembersL::RANK, "lock taken out of order") };
        todo!()
    }
    /// Ends every other thread, and returns once they have gone. Fails if the process is ending.
    pub fn narrow(&self, at: &mut At<'_, Top>, me: &Current<'_, S>) -> Result<Sole, Ended> {
        todo!()
    }
    /// The process's space and this CPU's change together. The token can't sleep, so nothing sees
    /// one without the other. `s` must come from this process's own `narrow`.
    pub fn commit_space(
        &self,
        s: &Sole,
        at: &mut At<'_, Drain>,
        cpu: &ThisCpu<S>,
        new: Ref<Space<S>>,
    ) -> OldSpace<S> {
        let old = self.space.with(at, |now, _| now.0.replace(new.clone()));
        // SAFETY: `cpu` holds `new` from here on.
        unsafe { new.activate() };
        todo!()
    }
    pub fn reopen(&self, s: Sole, at: &mut At<'_, Top>) {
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
        let space = Space::new(at, &self.memory)?;
        todo!()
    }
}

/// The only record of who is in a process. A thread is on it until its very last act.
struct Members<S: Sys> {
    phase: Phase,
    threads: PhantomData<Ref<Thread<S>>>,
}
#[derive(Clone, Copy, Debug)]
enum Want {
    Sole(ThreadId),
    Closed,
}
enum Got {
    Sole(Sole),
    Closed(End),
}
impl<S: Sys> State for Members<S> {
    type Want = Want;
    type Got = Got;
    const NAME: &'static str = "the members of a process";
    fn ready(&self, want: &Want) -> bool {
        todo!()
    }
    fn take(&mut self, want: &Want) -> Got {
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
    pub fn release<H: Level>(self, at: &mut At<'_, H>) {
        todo!()
    }
}

/// A vfork child's use of its parent's space. The parent waits until it is given back.
#[must_use = "a dropped `Loan` stops a test build: call `release`"]
pub struct Loan<S: Sys> {
    lender: Ref<Process<S>>,
}
impl<S: Sys> Loan<S> {
    pub fn release<H: Level>(self, at: &mut At<'_, H>) {
        todo!()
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
