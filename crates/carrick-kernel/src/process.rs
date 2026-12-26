//! Processes: who is in one, and how it ends (LEAVE).
use crate::{
    Begin, Container, Cx, Kernel, Launch, NoMoreStarts, ProcessRole, Program, Roles, ThisCpu,
    Thread, ThreadId,
    drain::{catch_up, drain_here, drain_quietly},
};
use carrick_mem::{Pooled, Ref, Space, Sys, Vacant};
use carrick_sync::{
    At, ContainerL, Current, Drain, Ended, Gate, Killed, Level, Locked, MembersL, ObjectL, State,
    Top, Until,
};
use carrick_wire::{End, How, Noted, StartError, check, must, stop, wrong};

#[cfg(carrick_planted)]
use core::hint::spin_loop;
use core::{convert::Infallible, mem::ManuallyDrop};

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
    /// One without a thread. The container doesn't know it yet. `load` is how the load went, if it's over. That of
    /// a copy is: its program has been running.
    pub(crate) fn new(
        role: Ref<dyn ProcessRole<S>>,
        space: Ref<Space<S>>,
        container: Ref<Container<S>>,
        load: Option<Result<(), StartError>>,
    ) -> Process<S> {
        Process {
            members: Gate::new(Members {
                phase: Phase::Open,
                load,
                thread: None,
            }),
            space: Locked::new(CurrentSpace {
                space: Some(space),
                loan: None,
            }),
            role,
            container,
        }
    }
    /// Anyone who has a `Ref` may. The first one wins, and its code is 0.
    pub fn end<H: Level>(&self, at: &mut At<'_, H>, why: Kill) {
        let how = match why {
            Kill::Asked => How::Killed,
            Kill::OutOfMemory => How::OutOfMemory,
        };
        self.end_as(at, End { how, code: 0 })
    }
    /// For its own personality only, because a code means something in its terms alone: one of its programs ends another.
    /// The first one wins here too. So whoever comes later doesn't change what the process's parent hears.
    pub fn end_as<H: Level>(&self, at: &mut At<'_, H>, end: End) {
        self.members.with(at, |members, at| {
            members.end(at, end);
            if let Some(thread) = &members.thread {
                thread.hurry(at)
            }
        })
    }
    /// Its first thread, before anybody can run it. Only the kernel's own list has had the process until now, and nobody
    /// ends one from there.
    pub(crate) fn gets(&self, at: &mut At<'_, ContainerL>, thread: &Ref<Thread<S>>) {
        self.space.with(at, |now, at| {
            let space = must(now.space.as_ref(), HAS_A_SPACE);
            let not_here = [
                wrong!(ABorrowerIsntCounted),
                wrong!(ABorrowerCountsTooEarly),
            ];
            if now.loan.is_none() || !not_here.contains(&true) {
                space.is_for_one_more(at)
            }
        });
        self.members.with(at, |members, _| {
            check(
                members.phase == Phase::Open,
                "a process has ended before it had a thread",
            );
            members.thread = Some(thread.clone())
        })
    }
    /// Nobody has ended it.
    pub(crate) fn is_open(&self, at: &mut At<'_, ContainerL>) -> bool {
        self.members.with(at, |members, _| members.goes_on())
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
        let space = self.space.with(at, |now, _| now.space.clone());
        must(space, HAS_A_SPACE)
    }
    /// Its old one, and whose that was.
    fn changes_space(&self, at: &mut At<'_, Top>, new: Ref<Space<S>>) -> OldSpace<S> {
        new.is_for_one_more(at);
        self.space.with(at, |now, _| {
            let old = must(now.space.replace(new), HAS_A_SPACE);
            OldSpace {
                space: Some(old),
                loan: now.loan.take(),
            }
        })
    }
    /// It is a child that has the space of `lender`, which sleeps until this process lets go of it. Nobody runs in it yet, so
    /// nobody can give the space back before this.
    pub(crate) fn borrows(&self, at: &mut At<'_, ContainerL>, lender: &Ref<Thread<S>>) {
        lender.lent.with(at, |lent, _| {
            check(!lent.0, "a thread that has lent its space makes a child");
            lent.0 = true
        });
        let loan = Loan {
            lender: lender.clone(),
        };
        let before = self.space.with(at, |now, _| now.loan.replace(loan));
        check(
            before.is_none(),
            "a new process has borrowed its space twice",
        )
    }
    /// For the idle check: its container doesn't know it, though its thread hasn't left.
    pub(crate) fn is_lost(&self, at: &mut At<'_, Drain>) -> Option<ThreadId> {
        let thread = self.members.with(at, |members, _| {
            members.thread.as_ref().map(|thread| thread.id())
        })?;
        (!self.container.has(at, thread)).then_some(thread)
    }
    /// The last thread has let go of its space, and touches nothing of the process after this. The container knows the process by
    /// that one's number.
    pub(crate) fn last_out(&self, mut at: At<'_, Top>, thread: &Thread<S>) {
        let number = thread.id();
        // Before the container ends, because that would end this process too, if nobody had.
        let end = self.members.with(&mut at, |members, _| members.ending());
        // And this before anybody hears of the end, so that nobody can start anything beside it any more.
        if end.how != How::Killed || !wrong!(AKilledFirstEndsNobody) {
            self.container.ends_with(&mut at, number)
        }
        if wrong!(ClosedBeforeItsRoleEnds) {
            drop(self.members.with(&mut at, |members, _| members.close()))
        }
        if !wrong!(ProcessKeepsItsSpace) {
            let (space, loan) =
                (self.space).with(&mut at, |now, _| (now.space.take(), now.loan.take()));
            if let Some(space) = space {
                let note = Some(&thread.note).filter(|_| !wrong!(TheSpaceGetsNoNote));
                space.lets_go(&mut at, note);
                if wrong!(TheNoteGoesWithTheSpace) {
                    thread.note.goes()
                }
            }
            if let Some(loan) = loan
                && !wrong!(AnExitKeepsTheLoan)
            {
                loan.release(&mut at)
            }
        }
        // All that the thread has dropped ends now, and the program's memory. The process's role tells others of the
        // end. By then a pipe's last writer has gone, and no page counts for this process any more.
        if !wrong!(ThreadsErrandsWait) {
            drain_quietly::<S>(&mut at.lend())
        }
        let mut last = LastOut { at, process: self };
        self.role.ending(&mut last, end);
        let LastOut { mut at, .. } = last;
        if !wrong!(ClosedBesideErrands) {
            drain_quietly::<S>(&mut at.lend())
        }
        if wrong!(ItsOutputsRingAlone) {
            drain_here::<S>(&mut at.lend())
        }
        if wrong!(NobodyRingsForWhoLeaves) {
            ThisCpu::<S>::here(&mut at).0.host.must_ring.set(false)
        }
        if !wrong!(ClosedBeforeItsRoleEnds) {
            drop(self.members.with(&mut at, |members, _| members.close()))
        }
        self.container.leave(&mut at, number, end);
        if wrong!(TheNoteGoesBeforeTheStack) {
            thread.note.goes();
            drain_quietly::<S>(&mut at.lend())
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
const NOT_NAMED: &str = "a wait ended for a reason that it hadn't named";
const HAS_A_SPACE: &str = "a process whose thread runs has a space";

/// `exec`. All of it is the running thread's, so it can't be done to another process. Another's [`Sole`] would build,
/// because it says whose it is only by its number. So both that take one [`check`] that it's this thread's.
/// Whatever can fail comes before [`narrow`](Cx::narrow).
impl<S: Sys> Cx<'_, S> {
    /// Ends every other thread of the process, and returns once they have gone. It only fails if the process is
    /// ending.
    pub fn narrow(&mut self) -> Result<Sole, Killed> {
        let me = self.thread().id();
        let members = &self.process().members;
        let until = Until::default();
        let Ok::<_, Infallible>(got) = members.wait_unless(
            &mut self.at,
            &self.me,
            Want::Sole(me),
            until,
            |members, _| {
                members.narrow(me);
                Ok(())
            },
        );
        match got {
            Ok(Got::Sole(sole)) => Ok(sole),
            Err(Ended::Killed(why)) => Err(why),
            Ok(Got::Loaded(_) | Got::Closed(_)) => stop(ANOTHER),
            Err(Ended::Attention(_) | Ended::TimedOut) => stop(NOT_NAMED),
        }
    }
    /// The process's space, this CPU's, and this thread's own change together: the one in [`space`](Cx::space), and
    /// the one that the scheduler reads. No drain point and no sleep comes between, so nothing sees one without
    /// the others.
    pub fn commit_space(&mut self, sole: &Sole, new: Ref<Space<S>>) -> OldSpace<S> {
        self.is_ours(sole);
        let old = self.process().changes_space(&mut self.at, new);
        self.enter_new_space();
        old
    }
    /// Waits until the child has let go of this thread's space, if it has [lent](Cx::lend) it to one. Only a kill ends that
    /// earlier. The child then goes on in the space, and it's the child's alone once this process has left.
    pub fn has_it_back(&mut self) -> Result<(), Killed> {
        let lent = &self.thread().lent;
        match lent.wait(&mut self.at, &self.me, (), Until::default()) {
            Ok(()) => Ok(()),
            Err(Ended::Killed(why)) => Err(why),
            Err(Ended::Attention(_) | Ended::TimedOut) => stop(NOT_NAMED),
        }
    }
    /// The process may have more threads again. A kill that has come since [`narrow`](Cx::narrow) stays.
    pub fn reopen(&mut self, sole: Sole) {
        self.is_ours(&sole);
        let members = &self.process().members;
        members.with(&mut self.at, |members, _| members.reopen(sole.spend()))
    }
    fn is_ours(&self, sole: &Sole) {
        let ours = sole.thread == self.thread().id();
        check(
            ours || wrong!(AnyonesSoleWillDo),
            "LEAVE: this `Sole` is another thread's",
        )
    }
}
/// How a process ended that never became its program. Whoever wants to know why asks [`Process::loaded`].
fn never_ran(why: StartError) -> End {
    let how = match why {
        StartError::NoMemory => How::OutOfMemory,
        StartError::NoPersonality
        | StartError::BadProgram
        | StartError::NotFound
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
        let container = Ref::new(at, self.containers, Container::new())?;
        let process = Process::new(process, Space::new(at)?, container.clone(), None);
        let process = Ref::new(at, self.processes, process)?;
        let program = Program {
            process: process.clone(),
            role: thread,
        };
        let place = Vacant::new(at)?;
        let id = self.id_for_a_launch(at).ok_or(StartError::Killed)?;
        let thread = self.new_thread(at, id, Some(program), Begin::Load(what))?;
        container.begin(at, place, &thread)?;
        Ok(process)
    }
    /// Ends every container, and so every program, whoever has started it. Nothing starts after that.
    ///
    /// Somebody may be starting one just now. If its thread has a number already, its container was in the list
    /// before that, so we find it. If not, there is no number for it any more.
    pub(crate) fn end_all(&self, at: &mut At<'_, Top>) {
        #[cfg(carrick_planted)]
        if wrong!(ClosesAfterTheWalk) {
            return self.end_all_and_then_close(at);
        }
        let closed = self.start_no_more(at);
        self.end_each(at, &closed)
    }
    /// Ends all that are there. That's all of them only if nothing starts any more: one that comes just after the
    /// last look at the list would get away.
    fn end_each(&self, at: &mut At<'_, Top>, _: &NoMoreStarts) {
        let mut last = None;
        while let Some(container) = self.containers.after(&mut at.lend(), last.as_ref()) {
            container.end(at, Kill::Asked);
            last = Some(container);
            if wrong!(StopEndsOneProgram) {
                break;
            }
        }
    }
    /// Under a mistake. Just between the two, somebody starts one more.
    #[cfg(carrick_planted)]
    fn end_all_and_then_close(&self, at: &mut At<'_, Top>) {
        let mut last = None;
        for _ in 0..self.containers.live() {
            let next = self.containers.after(&mut at.lend(), last.as_ref());
            let container = must(next, "somebody holds it there");
            container.end(at, Kill::Asked);
            last = Some(container)
        }
        let new = loop {
            if let Some(new) = self.containers.after(&mut at.lend(), last.as_ref()) {
                break new;
            }
            spin_loop()
        };
        while new.has_nobody_yet(at) {
            spin_loop()
        }
        self.start_no_more(at);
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
    /// Nobody has ended the process.
    fn goes_on(&self) -> bool {
        match self.phase {
            Phase::Open | Phase::Narrowing(_) => true,
            Phase::Ending(_) | Phase::Closed(_) => false,
        }
    }
    /// The only way to an end, for a kill as for a program's own exit. The first one wins, and
    /// tells the thread, which leaves before it would go on with its program. If there is none yet, it hears of it
    /// [as it comes](Process::gets).
    fn end(&mut self, at: &mut At<'_, MembersL>, end: End) {
        let first = self.goes_on() && !(wrong!(AnExecCantBeKilled) && self.phase != Phase::Open);
        if first || wrong!(TheSecondEndWins) && !matches!(self.phase, Phase::Closed(_)) {
            self.phase = Phase::Ending(end)
        }
        let Some(thread) = &self.thread else {
            return;
        };
        if end.how == How::OutOfMemory {
            let noted = if first {
                Noted::Ended
            } else {
                Noted::EndedBefore
            };
            if first || !wrong!(NobodySaysItCameSecond) {
                thread.errand.note(noted)
            }
        }
        if first && !wrong!(KillTellsNobody) {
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
    /// `me` is to be the only one. If the process is ending, that stays, and `me` hears of it as it waits.
    fn narrow(&mut self, me: ThreadId) {
        if self.phase == Phase::Open || wrong!(NarrowForgetsAKill) {
            self.phase = Phase::Narrowing(me)
        }
    }
    fn reopen(&mut self, me: ThreadId) {
        if self.phase == Phase::Narrowing(me) || wrong!(ReopenForgetsAKill) {
            self.phase = Phase::Open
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
            // Slice 4: and the others have left. Until then there are none.
            Want::Sole(me) => self.phase == Phase::Narrowing(*me),
            Want::Closed => matches!(self.phase, Phase::Closed(_)),
        }
    }
    fn take(&mut self, want: &Want) -> Got {
        match (want, self.load, self.phase) {
            (Want::Loaded, Some(how), _) => Got::Loaded(how),
            (Want::Closed, _, Phase::Closed(end)) => Got::Closed(end),
            (Want::Sole(me), _, Phase::Narrowing(_)) => Got::Sole(Sole {
                thread: *me,
                spent: false,
            }),
            (Want::Loaded | Want::Sole(_) | Want::Closed, ..) => stop("`ready` said so"),
        }
    }
}

struct CurrentSpace<S: Sys> {
    /// Until the last thread has left.
    space: Option<Ref<Space<S>>>,
    /// It is another process's, whose thread waits for it.
    loan: Option<Loan<S>>,
}
impl<S: Sys> carrick_sync::Law for CurrentSpace<S> {
    /// Nothing waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Proof that its thread, the one with this number, is the only one left in its process. Without
/// [`reopen`](Cx::reopen) the process could never have another one.
#[must_use = "a dropped `Sole` stops a test build: call `reopen`"]
pub struct Sole {
    thread: ThreadId,
    spent: bool,
}
impl Sole {
    fn spend(mut self) -> ThreadId {
        self.spent = true;
        self.thread
    }
}
impl Drop for Sole {
    fn drop(&mut self) {
        if cfg!(debug_assertions) && !wrong!(NobodyMissesAReopen) {
            check(self.spent, "LEAVE: nobody reopened a process")
        }
    }
}

/// What `exec` or an exit has let go of. A vfork parent may be waiting for it.
#[must_use = "a dropped `OldSpace` stops a test build: call `release` or `leaves`"]
pub struct OldSpace<S: Sys> {
    /// Until it's released.
    space: Option<Ref<Space<S>>>,
    loan: Option<Loan<S>>,
}
impl<S: Sys> OldSpace<S> {
    /// The last thread out calls it at a drain point. The space goes with the last CPU that still has it.
    pub fn release<H: Level>(self, at: &mut At<'_, H>) {
        if let Some(loan) = self.leaves(at) {
            loan.release(at)
        }
    }
    /// The space goes now, and whoever has lent it still waits until the [`Loan`] is released.
    pub fn leaves<H: Level>(mut self, at: &mut At<'_, H>) -> Option<Loan<S>> {
        let space = self.space.take();
        if let Some(space) = &space
            && !wrong!(AnOldSpaceStaysCounted)
        {
            // Whoever becomes another program hasn't been refused anything that it can't live without.
            space.lets_go(at, None)
        }
        if wrong!(AnOldSpaceIsKept) {
            let _for_ever = ManuallyDrop::new(space);
        } else {
            drop(space)
        }
        self.loan.take().filter(|_| !wrong!(AnExecKeepsTheLoan))
    }
}
impl<S: Sys> Drop for OldSpace<S> {
    fn drop(&mut self) {
        if cfg!(debug_assertions) && !wrong!(NobodyMissesARelease) {
            check(self.space.is_none(), "LEAVE: nobody released an old space")
        }
    }
}

/// A child's use of its parent's space. The thread that made the child waits until it is given back.
///
/// It names that thread and no process. So the parent's other threads go on, and each may lend the space to a child of its own.
#[must_use = "whoever drops a `Loan` leaves a thread asleep for ever: call `release`"]
pub struct Loan<S: Sys> {
    lender: Ref<Thread<S>>,
}
impl<S: Sys> Loan<S> {
    /// The lender goes on. If it has been killed meanwhile, nobody hears of it.
    pub fn release<H: Level>(self, at: &mut At<'_, H>) {
        self.lender.lent.with(at, |lent, _| lent.0 = false)
    }
}
/// Whether a child has this thread's space. There is one such child at most, because the thread waits for it.
pub(crate) struct Lent(pub(crate) bool);
impl State for Lent {
    type Want = ();
    type Got = ();
    const NAME: &'static str = "the space that a thread has lent";
    fn ready(&self, _: &()) -> bool {
        !self.0
    }
    fn take(&mut self, _: &()) {}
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
    /// For long loops: a drain point, and a look at the clock. No kill ends the loop, because the process is over already, and
    /// what is left of it has to go.
    ///
    /// It keeps its CPU, unlike [`Cx::breathe`](crate::Cx::breathe). The thread is prompt, so of all that
    /// are ready it would be the first again. If it went behind the others, the end of a process would wait for whatever program
    /// computes, and that may be for ever. That can change once a program's turn has an end (slice 4). Until then, other CPUs
    /// take whoever a pause has made ready.
    pub fn pauses(&mut self) {
        catch_up::<S>(&mut self.at)
    }
}
