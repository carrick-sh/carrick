//! Processes: who is in one, and how it ends (LEAVE).
use crate::{
    Begin, Container, Cx, Kernel, Launch, ProcessRole, Program, Roles, Thread, ThreadId, drain_here,
};
use carrick_mem::{Pooled, Ref, Space, Sys};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Killed, Level, Locked, MembersL, ObjectL, State, Top, Until,
};
use carrick_wire::{End, How, StartError, check, must, stop, wrong};

#[cfg(carrick_planted)]
use core::hint::spin_loop;

pub struct Process<S: Sys> {
    pub(crate) members: Gate<Members<S>, MembersL, S>,
    space: Locked<CurrentSpace<S>, ObjectL, S>,
    role: Ref<dyn ProcessRole<S>>,
    container: Ref<Container<S>>,
}

/// Why anybody else ends a process. That it has exited or made a mistake, only its own program can say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kill {
    /// Somebody wanted it.
    Asked,
    /// Memory ran out, and this was the best victim.
    OutOfMemory,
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
        // It may never have had a thread: there was no memory for one, or somebody ended it before.
        let left = self.members.with(at, |members, _| match members.phase {
            Phase::Closed(_) => true,
            Phase::Open | Phase::Ending(_) => members.thread.is_none(),
            Phase::Narrowing(_) => false,
        });
        check(left, "LEAVE: a process went before its last thread");
    }
}
impl<S: Sys> Process<S> {
    pub(crate) fn new(role: Ref<dyn ProcessRole<S>>, space: Ref<Space<S>>, container: Ref<Container<S>>) -> Self {
        Process {
            members: Gate::new(Members {
                phase: Phase::Open,
                load: None,
                thread: None,
            }),
            space: Locked::new(CurrentSpace(Some(space))),
            role,
            container,
        }
    }
    pub(crate) fn begin<H: Level>(&self, at: &mut At<'_, H>, thread: Ref<Thread<S>>) {
        self.members.with(at, |members, _| members.thread = Some(thread))
    }
    /// Anyone who has a `Ref` may. The first one wins, and its code is 0.
    pub fn end<H: Level>(&self, at: &mut At<'_, H>, why: Kill) {
        let how = match why {
            Kill::Asked => How::Killed,
            Kill::OutOfMemory => How::OutOfMemory,
        };
        self.members.with(at, |members, at| {
            members.end(at, End { how, code: 0 });
            if let Some(thread) = &members.thread {
                thread.hurry(at)
            }
        })
    }
    /// Its first thread, before anybody can run it. Whoever has ended the process meanwhile couldn't tell the
    /// thread, so it's refused, and never runs.
    pub(crate) fn join(
        &self,
        at: &mut At<'_, Top>,
        thread: Ref<Thread<S>>,
    ) -> Result<(), StartError> {
        self.members.with(at, |members, _| {
            if members.phase != Phase::Open && !wrong!(JoinsWhatHasEnded) {
                return Err(StartError::Killed);
            }
            members.thread = Some(thread);
            Ok(())
        })
    }
    /// Its first thread says how the load went, and hears whether the program may run. If somebody has ended
    /// the process meanwhile, that is why it never does, whatever the load has made of it.
    pub(crate) fn has_loaded(
        &self,
        at: &mut At<'_, Top>,
        how: Result<(), StartError>,
    ) -> Result<(), StartError> {
        self.members.with(at, |members, at| {
            let how = if members.phase == Phase::Open || wrong!(LoadHidesTheKill) {
                how
            } else {
                Err(StartError::Killed)
            };
            members.load = Some(how);
            if let Err(why) = how
                && !wrong!(FailedLoadStaysOpen)
            {
                members.end(at, never_ran(why))
            }
            how
        })
    }
    /// Its own program says so, or has made a mistake. The first one wins.
    pub(crate) fn ends_itself(&self, at: &mut At<'_, Top>, end: End) {
        self.members.with(at, |members, at| members.end(at, end))
    }
    pub(crate) fn role(&self) -> &dyn ProcessRole<S> {
        &*self.role
    }
    /// For the idle check: a thread that doesn't know that its process ends.
    pub(crate) fn not_told(&self, at: &mut At<'_, Drain>) -> Option<ThreadId> {
        self.members.with(at, |members, _| {
            let ends = matches!(members.phase, Phase::Ending(_));
            let thread = members.thread.as_ref().filter(|_| ends)?;
            thread.word().alive().is_ok().then(|| thread.id())
        })
    }
    pub(crate) fn current_space(&self, at: &mut At<'_, Top>) -> Ref<Space<S>> {
        let space = self.space.with(at, |space, _| space.0.clone());
        must(space, "a process whose thread runs has a space")
    }
    /// The last thread has let go of its space, and touches nothing of the process after this.
    pub(crate) fn last_out(&self, mut at: At<'_, Top>) {
        let end = self.members.with(&mut at, |members, _| members.ending());
        if wrong!(ClosedBeforeItsRoleEnds) {
            drop(self.members.with(&mut at, |members, _| members.close()))
        }
        if !wrong!(ProcessKeepsItsSpace) {
            drop(self.space.with(&mut at, |space, _| space.0.take()))
        }
        let mut last = LastOut { at, process: self };
        self.role.ending(&mut last, end);
        let LastOut { mut at, .. } = last;
        if !wrong!(ClosedBesideErrands) {
            drain_here::<S>(&mut at.lend())
        }
        if !wrong!(ClosedBeforeItsRoleEnds) {
            let me = self.members.with(&mut at, |members, _| members.close());
            let me = must(me, "it was in here");
            self.container.leave(&mut at, me.id(), end)
        }
    }
    /// Waits until the program has loaded, or never will.
    pub fn loaded(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Result<(), StartError>, Ended> {
        match self.members.wait(at, me, Want::Loaded, until)? {
            Got::Loaded(how) => Ok(how),
            Got::Sole(_) | Got::Closed(_) => stop(ANOTHER),
        }
    }
    /// The one that it's in for life.
    pub fn container(&self) -> &Ref<Container<S>> {
        &self.container
    }
    /// Waits until the last thread has left.
    pub fn closed(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<End, Ended> {
        match self.members.wait(at, me, Want::Closed, until)? {
            Got::Closed(end) => Ok(end),
            Got::Sole(_) | Got::Loaded(_) => stop(ANOTHER),
        }
    }
}
const ANOTHER: &str = "a wait for a process got what it hadn't asked for";

/// `exec`. All of it is the running thread's, so it can't be done to another process, or with another's [`Sole`].
/// Whatever can fail comes before [`narrow`](Cx::narrow).
impl<S: Sys> Cx<'_, S> {
    /// Ends every other thread of the process, and returns once they have gone. It only fails if the process is
    /// ending.
    pub fn narrow(&mut self) -> Result<Sole, Killed> {
        let id = self.thread().id();
        let members = &self.process().members;
        members.with(&mut self.at, |members, _| if members.phase == Phase::Open { members.phase = Phase::Narrowing(id) });
        match members.wait(&mut self.at, &self.me, Want::Sole(id), Until::default()) {
            Ok(Got::Sole(sole)) => Ok(sole),
            Ok(_) => stop(ANOTHER),
            Err(Ended::Killed(why)) => Err(why),
            Err(_) => stop("nothing else ends it"),
        }
    }
    /// The process's space, this CPU's, and this thread's own change together: the one in [`space`](Cx::space), and
    /// the one that the scheduler reads. No drain point and no sleep comes between, so nothing sees one without
    /// the others.
    pub fn commit_space(&mut self, sole: &Sole, new: Ref<Space<S>>) -> OldSpace<S> {
        let process = self.process();
        let first = process.space.with(&mut self.at, |space, _| space.0.replace(new.clone()));
        let thread = self.thread();
        let old = self.space.change(thread, &mut self.at, new);
        drop(first);
        OldSpace { space: old, loan: None }
    }
    /// The process may have more threads again. A kill that has come since [`narrow`](Cx::narrow) stays.
    pub fn reopen(&mut self, sole: Sole) {
        self.process().members.with(&mut self.at, |members, _| if members.phase == Phase::Narrowing(sole.0) { members.phase = Phase::Open })
    }
}
/// How a process ended that never became its program. Whoever wants to know why asks [`Process::loaded`].
fn never_ran(why: StartError) -> End {
    let how = match why {
        StartError::NoMemory => How::OutOfMemory,
        StartError::NoPersonality
        | StartError::BadProgram
        | StartError::SharedPage
        | StartError::Killed => How::Killed,
    };
    End { how, code: 0 }
}

impl<S: Sys> Kernel<S> {
    /// The only way to start a program that no program of its own kind started. Returns before the
    /// program has loaded. Fails with [`StartError::Killed`] once the machine is to stop. A program may still
    /// hear of that, a moment before it is ended itself.
    pub fn launch(
        &'static self,
        at: &mut At<'_, Top>,
        what: Launch<S>,
    ) -> Result<Ref<Process<S>>, StartError> {
        let kind = self.kinds.find(what.personality);
        let kind = kind.ok_or(StartError::NoPersonality)?;
        let Roles { process, thread } = kind.admit(at, &what)?;
        let container = Ref::new(at, &self.containers, Container::new())?;
        let space = Space::new(at)?;
        let process = Process::new(process, space, container);
        let process = Ref::new(at, &self.processes, process)?;
        let program = Program {
            process: process.clone(),
            role: thread,
        };
        self.start(at, Some(program), Begin::Load(kind, what))?;
        Ok(process)
    }
    /// Ends every program, whoever has started it. Nothing starts after that.
    ///
    /// Somebody may be starting one just now. If its thread has a number already, its process was in the list
    /// before that, so we find it. If not, there is no number for it any more.
    pub(crate) fn end_all(&self, at: &mut At<'_, Top>) {
        #[cfg(carrick_planted)]
        if wrong!(ClosesAfterTheWalk) {
            return self.end_all_and_then_close(at);
        }
        if !wrong!(StartsBesideTheStop) {
            self.start_no_more(at)
        }
        let mut last = None;
        while let Some(process) = self.processes.after(&mut at.lend(), last.as_ref()) {
            process.container().end(at, Kill::Asked);
            last = Some(process);
            if wrong!(StopEndsOneProgram) {
                break;
            }
        }
    }
    /// Under a mistake. Just between the two, somebody starts one more.
    #[cfg(carrick_planted)]
    fn end_all_and_then_close(&self, at: &mut At<'_, Top>) {
        let mut last = None;
        for _ in 0..self.processes.live() {
            let next = self.processes.after(&mut at.lend(), last.as_ref());
            let process = must(next, "somebody holds it there");
            process.end(at, Kill::Asked);
            last = Some(process)
        }
        let new = loop {
            if let Some(new) = self.processes.after(&mut at.lend(), last.as_ref()) {
                break new;
            }
            spin_loop()
        };
        while new.members.with(at, |new, _| new.thread.is_none()) {
            spin_loop()
        }
        self.start_no_more(at)
    }
}

/// How far a process has come. Until slice 4 it has one thread, which is in it until its very last act.
pub(crate) struct Members<S: Sys> {
    phase: Phase,
    /// How the load went, once it's over.
    load: Option<Result<(), StartError>>,
    /// Whom a kill has to reach. The thread has a count on the process too, so it takes this out at the end.
    thread: Option<Ref<Thread<S>>>,
}
impl<S: Sys> Members<S> {
    /// The only way out of [`Phase::Open`], for a kill as for a program's own exit. The first one wins, and
    /// tells the thread, which leaves before it would go on with its program. If there is none yet, it can't
    /// [`join`](Process::join) any more.
    fn end(&mut self, at: &mut At<'_, MembersL>, end: End) {
        let first = self.phase == Phase::Open;
        if first || wrong!(TheSecondEndWins) && !matches!(self.phase, Phase::Closed(_)) {
            self.phase = Phase::Ending(end)
        }
        if first
            && let Some(thread) = &self.thread
            && !wrong!(KillTellsNobody)
        {
            thread.kill(at)
        }
    }
    /// For its last thread.
    fn ending(&self) -> End {
        match self.phase {
            Phase::Ending(end) => end,
            Phase::Open | Phase::Narrowing(_) | Phase::Closed(_) => {
                stop("LEAVE: the last thread left a process that hadn't ended")
            }
        }
    }
    #[must_use = "dropped once the lock is open"]
    fn close(&mut self) -> Option<Ref<Thread<S>>> {
        self.phase = Phase::Closed(self.ending());
        self.thread.take()
    }
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum Want {
    Loaded,
    Sole(ThreadId),
    Closed,
}
pub(crate) enum Got {
    Loaded(Result<(), StartError>),
    Sole(Sole),
    Closed(End),
}
impl<S: Sys> State for Members<S> {
    type Want = Want;
    type Got = Got;
    const NAME: &'static str = "the members of a process";
    fn ready(&self, want: &Want) -> bool {
        match want {
            Want::Loaded => self.load.is_some(),
            Want::Sole(_) => todo!("slice 2, F5"),
            Want::Closed => matches!(self.phase, Phase::Closed(_)),
        }
    }
    fn take(&mut self, want: &Want) -> Got {
        match (want, self.load, self.phase) {
            (Want::Loaded, Some(how), _) => Got::Loaded(how),
            (Want::Closed, _, Phase::Closed(end)) => Got::Closed(end),
            (Want::Sole(_), ..) => todo!("slice 2, F5"),
            (Want::Loaded | Want::Closed, ..) => stop("`ready` said so"),
        }
    }
}

struct CurrentSpace<S: Sys>(Option<Ref<Space<S>>>);
impl<S: Sys> carrick_sync::Law for CurrentSpace<S> {
    /// Nothing waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Proof that its thread is the only one left. Spend it with [`Cx::reopen`].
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
        self.lender.members.with(at, |_, _| todo!("slice 4: vfork"))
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
