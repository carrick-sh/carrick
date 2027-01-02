//! Processes: who is in one, and how it ends (LEAVE).
use crate::{
    Begin, ClockPage, Container, Cx, Finding, Kernel, Launch, NoMoreStarts, ProcessRole, Program,
    Role, Roles, Spent, ThisCpu, Thread, ThreadId, ThreadRole, Usage,
    bells::Bells,
    container::Places,
    drain::{drain_here, drain_quietly, finishes},
    worked::Account,
};
use carrick_arch::{KernelStack, Pages};
use carrick_mem::{
    Bytes, Held, Map, MostThreads, OneThread, Owner, Owners, Pooled, Ref, Space, StillHas, Sys,
    TakeError, Tally, Vacant, gives_soon,
};
use carrick_sync::{
    At, ContainerL, Current, Drain, Ended, Gate, Goal, Killed, Level, Locked, MaySleep, MembersL,
    Meter, Node, ObjectL, Observer, Spin, State, Ticks, TimerL, Top, Until, WhichWork,
};
use carrick_wire::{Count, End, How, Noted, PersonalityName, StartError, check, must, stop, wrong};

#[cfg(carrick_planted)]
use carrick_sync::Prompt;
#[cfg(carrick_planted)]
use core::hint::spin_loop;
use core::{convert::Infallible, mem::ManuallyDrop, ops::Deref};

/// The core's own number for a process: that of its first thread, which nobody gets twice. It stays the process's when that thread
/// has gone. A program never sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ProcessId(ThreadId);
impl ProcessId {
    /// Lower than any.
    pub(crate) const NONE: ProcessId = ProcessId(ThreadId::NONE);
    /// `first` is its first thread's.
    pub(crate) fn of(first: ThreadId) -> ProcessId {
        ProcessId(first)
    }
    /// Nobody is between the two.
    pub(crate) fn next(self) -> ProcessId {
        ProcessId(self.0.next())
    }
    /// For a report.
    pub(crate) fn first_thread(self) -> ThreadId {
        self.0
    }
}

pub struct Process<S: Sys> {
    id: ProcessId,
    pub(crate) members: Gate<Members<S>, MembersL, S>,
    space: Locked<CurrentSpace<S>, ObjectL, S>,
    role: Ref<dyn ProcessRole<S>>,
    container: Ref<Container<S>>,
    /// Which page shows its program the time, if it has one.
    pub(crate) clock: Option<Ref<ClockPage<S>>>,
    /// How long its threads have worked.
    pub(crate) account: Account,
    /// Who waits until they have worked for so long.
    pub(crate) bells: Bells<S>,
}

/// Why anybody else ends a process. That it has exited or made a mistake, only its own program can say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kill {
    /// Somebody wanted it.
    Asked,
    /// Memory ran out, and this was the best victim.
    OutOfMemory,
}
impl Kill {
    fn as_an_end(self) -> End {
        let how = match self {
            Kill::Asked => How::Killed,
            Kill::OutOfMemory => How::OutOfMemory,
        };
        End { how, code: 0 }
    }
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
            Phase::Open | Phase::Ending(_) => members.is_empty(),
            Phase::Narrowing(_) => false,
        });
        check(left, "LEAVE: a process went before its last thread");
    }
}
impl<S: Sys> Process<S> {
    /// One without a thread. The container doesn't know it yet. `load` is how the load went, if it's over. That of
    /// a copy is: its program has been running. `most_before` is how much memory counts for it already.
    pub(crate) fn new(
        id: ProcessId,
        role: Ref<dyn ProcessRole<S>>,
        space: Ref<Space<S>>,
        container: Ref<Container<S>>,
        load: Option<Result<(), StartError>>,
        most_before: Pages,
    ) -> Process<S> {
        let memory = Some(space.owners().clone());
        let mut clock = role.clock_page();
        if wrong!(ACopyHasNoPage) && load.is_some() {
            clock = None
        }
        if clock.is_some() {
            container.owed().is_wanted()
        }
        Process {
            id,
            members: Gate::new(Members {
                phase: Phase::Open,
                load,
                counts: None,
                all: Map::new(),
                stacks: Held::nothing(container.tally().clone()),
                stay: 0,
                hidden: None,
                own: None,
                told: ThreadId::NONE,
                memory,
                has_to_go: false,
            }),
            space: Locked::new(CurrentSpace {
                space: Some(space),
                most_before,
            }),
            role,
            container,
            clock,
            account: Account::new(),
            bells: Bells::new(),
        }
    }
    /// The node of [`Kernel::enrol_for`] waits for nothing afterwards. Whoever ends a process takes all of them off before its last thread has
    /// gone: the gate goes with the process.
    pub fn forgets<H: Level>(
        &self,
        at: &mut At<'_, H>,
        of: WhichWork,
        node: &Node<Meter, TimerL, S>,
    ) {
        let _it_was_too_late = self.bells.gate(of).withdraw(at, node);
    }
    /// Anyone who has a `Ref` may. The first one wins, and its code is 0.
    pub fn end<H: Level>(&self, at: &mut At<'_, H>, why: Kill) {
        self.end_as(at, why.as_an_end())
    }
    /// For its own personality only, because a code means something in its terms alone: one of its programs ends another.
    /// The first one wins here too. So whoever comes later doesn't change what the process's parent hears.
    pub fn end_as<H: Level>(&self, at: &mut At<'_, H>, end: End) {
        self.members
            .with(at, |members, at| _ = members.end(at, end))
    }
    /// For its container, which ends. Says how many threads have heard of it just now.
    ///
    /// Bare: a count of threads.
    pub(crate) fn ends_with_all(&self, at: &mut At<'_, ContainerL>, why: Kill) -> usize {
        let end = why.as_an_end();
        self.members.with(at, |members, at| members.end(at, end))
    }
    /// Its first thread, before anybody can run it. Only the kernel's own list has had the process until now, and nobody
    /// ends one from there. `counts` is the process's own place in the container.
    pub(crate) fn gets(
        &self,
        at: &mut At<'_, ContainerL>,
        place: PlaceOfOne<S>,
        thread: &Ref<Thread<S>>,
        counts: OneThread<S>,
    ) {
        // Nobody takes the space away in between: only a thread of the process does that, and it has none yet.
        let space = must(self.space.with(at, |now, _| now.space.clone()), HAS_A_SPACE);
        space.is_for_one_more(at);
        // Of these two, only a child in its maker's space isn't counted here. A loan says nothing about whose space it is.
        let isnt_counted = [
            wrong!(ABorrowerIsntCounted),
            wrong!(ABorrowerCountsTooEarly),
        ];
        if isnt_counted.contains(&true) && space.others_have_it(at) {
            let _nobody_has_it = space.owners().becomes_another(at, Owner::GoesOn);
        }
        self.members.with(at, |members, _| {
            check(
                members.phase == Phase::Open,
                "a process has ended before it had a thread",
            );
            members.counts = Some(counts);
            members.add(place, thread, None)
        })
    }
    /// Another thread, which `maker` has made. It is in here from now on, and will run. The space already counts this process as one
    /// that has it, and the new thread takes its own count on that as it begins.
    ///
    /// It's refused unless the process goes on with all its threads. Then `maker` has to go too, and hears that here if nobody has
    /// told it yet. There is no other way to be refused: `place` was taken before.
    pub(crate) fn joins<H: Spin>(
        &self,
        at: &mut At<'_, H>,
        (place, counts): (PlaceOfOne<S>, OneThread<S>),
        maker: &Thread<S>,
        thread: &Ref<Thread<S>>,
    ) -> Result<(), Killed> {
        self.members.with(at, |members, at| {
            if !wrong!(AThreadJoinsAnEnd) {
                members.goes_on_with(at, maker)?
            }
            members.add(place, thread, Some(counts));
            // In here, so that whoever finds it finds a thread that has begun.
            Thread::start(thread, at);
            Ok(())
        })
    }
    /// The [hidden thread](crate::HiddenRole), if there is one.
    pub(crate) fn hidden(&self, at: &mut At<'_, Top>) -> Option<Ref<Thread<S>>> {
        self.members
            .with(at, |members, _| members.hidden().cloned())
    }
    /// As [`joins`](Self::joins), but this is the hidden thread. Two threads may each have made one, and this hold decides: what comes back
    /// is the one that there is, and `thread` never was if that's another.
    pub(crate) fn gets_a_hidden_one(
        &self,
        at: &mut At<'_, Top>,
        place: PlaceOfOne<S>,
        maker: &Thread<S>,
        thread: &Ref<Thread<S>>,
    ) -> Result<Ref<Thread<S>>, Killed> {
        self.members.with(at, |members, at| {
            members.goes_on_with(at, maker)?;
            if let Some(its) = members.hidden()
                && !wrong!(BothMakeAThread)
            {
                return Ok(its.clone());
            }
            members.adds_the_hidden_one(place, thread);
            Thread::start(thread, at);
            Ok(thread.clone())
        })
    }
    /// For a thread of this process that is about to have a child.
    pub(crate) fn goes_on_with(
        &self,
        at: &mut At<'_, ContainerL>,
        thread: &Thread<S>,
    ) -> Result<(), Killed> {
        self.members
            .with(at, |members, at| members.goes_on_with(at, thread))
    }
    /// The first thing that a thread does on its way out, before anybody can hear of it. If all others have done this and nobody has
    /// ended the process by now, `own` is how it has ended. No other thread can come after that, because nobody is left who could make
    /// one.
    pub(crate) fn goes(&self, at: &mut At<'_, Top>, own: Option<End>) {
        self.members.with(at, |members, at| members.goes(at, own))
    }
    /// The very last thing that a thread does in its process. It has let go of the memory, and its CPU has too.
    ///
    /// Exactly one of them hears that it is the last. It needn't be the one that was the last to say that it [goes](Self::goes).
    pub(crate) fn retires(&self, at: &mut At<'_, Top>, me: ThreadId, who: Retires) -> Goes<S> {
        // Another thread may close the process right after this, and this one's stack is still on its way.
        if !wrong!(OnlyTheLastOneSaysThatItGives) {
            gives_soon::<S>()
        }
        // In a hold of its own, and the other one may do the same just now.
        let sees_another =
            wrong!(NobodyIsTheLast) && (self.members).with(at, |members, _| !members.has_only(me));
        let (its, goes, stays) = self.members.with(at, |members, at| {
            let (its, goes) = members.retires(at, me, who);
            // One of each process, or there would be no memory left before anybody counts.
            let only_one_is_left = || {
                let first = members.all.starting_at(&ThreadId::NONE);
                first.is_some_and(|(id, _)| members.has_only(*id))
            };
            let was_killed =
                || matches!(members.phase, Phase::Ending(end) if end.how != How::Exited);
            let one_stays = wrong!(AKilledThreadStays) && was_killed() && only_one_is_left();
            (its, goes, wrong!(ALeavingThreadStays) || one_stays)
        });
        if stays && matches!(goes, Goes::Others) {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            core::mem::forget(its);
        } else {
            drop(its);
        }
        if sees_another {
            return Goes::Others;
        }
        goes
    }
    /// What this thread has in the container, for whoever gives it back before the thread retires.
    pub(crate) fn place_of(&self, at: &mut At<'_, Drain>, its: ThreadId) -> Option<OneThread<S>> {
        self.members
            .with(at, |members, _| members.all.get_mut(&its)?.counts.take())
    }
    /// Whether it has another thread than this one. The hidden one counts too.
    pub(crate) fn has_another(&self, at: &mut At<'_, Drain>, me: ThreadId) -> bool {
        self.members.with(at, |members, _| !members.has_only(me))
    }
    /// Somebody has ended it, or its last thread has. One that only becomes another program goes on.
    ///
    /// Its threads hear of that only a few at a time. So whoever asks one of them may be told that the process goes on.
    pub fn is_ending<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.members.with(at, |members, _| {
            let is_alone = matches!(members.phase, Phase::Narrowing(_));
            !members.goes_on() || is_alone && wrong!(AnExecIsAnEnd)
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
            let how = match members.phase {
                Phase::Open => how,
                _ if wrong!(LoadHidesTheKill) => how,
                // Its memory was the best one to end while it still loaded.
                Phase::Ending(end)
                    if end.how == How::OutOfMemory && !wrong!(ALaunchHidesWhyItEnded) =>
                {
                    Err(StartError::NoMemory)
                }
                Phase::Narrowing(_) | Phase::Ending(_) | Phase::Closed(_) => {
                    Err(StartError::Killed)
                }
            };
            if members.phase == Phase::Open || !wrong!(AKilledLoadSaysNothing) {
                members.load = Some(how)
            }
            if let Err(why) = how
                && !wrong!(FailedLoadStaysOpen)
            {
                members.end(at, never_ran(why));
            }
            how
        })
    }
    /// Its own program says so, or has made a mistake. The first one wins.
    pub(crate) fn ends_itself(&self, at: &mut At<'_, Top>, end: End) {
        self.members.with(at, |members, at| {
            let is_overridden = match members.phase {
                Phase::Ending(_) if wrong!(AnExitOverridesAKill) => true,
                Phase::Ending(End {
                    how: How::OutOfMemory,
                    ..
                }) => wrong!(AnExitHidesThatMemoryRanOut),
                Phase::Ending(_) => false,
                Phase::Open | Phase::Narrowing(_) | Phase::Closed(_) => false,
            };
            if is_overridden {
                members.phase = Phase::Ending(end)
            }
            _ = members.end(at, end)
        })
    }
    pub(crate) fn id(&self) -> ProcessId {
        self.id
    }
    pub(crate) fn role(&self) -> &dyn ProcessRole<S> {
        &*self.role
    }
    /// For the idle check: a thread that has to go, doesn't know, and will never hear of it. The finding says why it has to.
    pub(crate) fn not_told(&self, at: &mut At<'_, Drain>) -> Option<(ThreadId, Finding)> {
        self.members.with(at, |members, _| members.forgotten())
    }
    /// For the idle check: it belongs to this process, which has all that it needs to run.
    pub(crate) fn has(&self, at: &mut At<'_, Drain>, thread: ThreadId) -> bool {
        self.members
            .with(at, |members, _| members.all.get(&thread).is_some())
    }
    pub(crate) fn current_space<H: Level>(&self, at: &mut At<'_, H>) -> Ref<Space<S>> {
        let space = self.space.with(at, |now, _| now.space.clone());
        must(space, HAS_A_SPACE)
    }
    /// Its old one, and how it stood with this process as it lost that.
    ///
    /// Whoever ends it says so to the memory that it has. So the memory changes in the hold of the members: nobody ends the process between
    /// the two, and each of the two memories knows the truth.
    fn changes_space(&self, at: &mut At<'_, Top>, new: Ref<Space<S>>) -> (Ref<Space<S>>, Owner) {
        let (old, then, its) = self.members.with(at, |members, at| {
            new.is_for_one_more(at);
            let then = if members.has_to_go {
                new.owners().has_to_go(at);
                Owner::HadToGo
            } else {
                Owner::GoesOn
            };
            let its = members.memory.replace(new.owners().clone());
            let old = self.space.with(at, |now, _| {
                if !wrong!(AnExecForgetsThePeak) {
                    now.most_before = now.most()
                }
                now.space.replace(new)
            });
            (old, then, its)
        });
        drop(its);
        (must(old, HAS_A_SPACE), then)
    }
    /// The most pages that it had at one time, in the memory that it has now or in one before that. It may have ended.
    pub fn most_pages<H: Level>(&self, at: &mut At<'_, H>) -> Pages {
        self.space.with(at, |now, _| now.most())
    }
    /// Under a mistake.
    #[cfg(carrick_planted)]
    pub(crate) fn names_the_hidden_one_of(&self, at: &mut At<'_, Top>, other: &Process<S>) {
        let its = other.members.with(at, |members, _| members.hidden);
        self.members.with(at, |members, _| members.hidden = its)
    }
    /// Under a mistake. The next thread of this process gets the loan of `thread`, which is about to retire.
    #[cfg(carrick_planted)]
    pub(crate) fn hands_the_loan_on(&self, at: &mut At<'_, Top>, thread: &Thread<S>) {
        let Some(loan) = thread.gives_back(at) else {
            return;
        };
        self.members.with(at, |members, at| {
            let next = members.all.starting_at(&thread.id().next());
            let (_, heir) = next.unwrap_or_else(|| stop("this mistake wants a second thread"));
            heir.loan.with(at, |its, _| its.0 = Some(loan))
        })
    }
    /// Under a mistake. The loan of whichever thread has one.
    #[cfg(carrick_planted)]
    pub(crate) fn somebodys_loan(&self, at: &mut At<'_, Top>) -> Option<Loan<S>> {
        self.members.with(at, |members, at| {
            let (_, first) = members.all.starting_at(&ThreadId::NONE)?;
            first.gives_back(at)
        })
    }
    /// For the idle check: its container doesn't know it, though a thread of it hasn't left.
    pub(crate) fn is_lost(&self, at: &mut At<'_, Drain>) -> bool {
        let has_one = self.members.with(at, |members, _| !members.is_empty());
        has_one && !self.container.has(at, self.id)
    }
    /// The last thread has retired, and the process has ended like this. The thread touches nothing of the process afterwards.
    ///
    /// `counts` is its place in the container. Its role decides how long that stays.
    pub(crate) fn last_out(
        &self,
        mut at: At<'_, Top>,
        me: &Current<'_, S>,
        thread: &Thread<S>,
        (end, counts): (End, Option<OneThread<S>>),
    ) {
        // The container knows the process by the number of its first thread, and this may be another.
        let number = if wrong!(TheFirstNumberGoesWithItsThread) {
            ProcessId::of(thread.id())
        } else {
            self.id
        };
        // Before anybody hears of the end, so that nobody can start anything beside it any more.
        if end.how != How::Killed || !wrong!(AKilledFirstEndsNobody) {
            self.container.ends_with(&mut at, number)
        }
        if wrong!(ClosedBeforeItsRoleEnds) {
            self.closes(&mut at)
        }
        if !wrong!(ProcessKeepsItsSpace) {
            // If its first thread has left before, that one has given the loan back.
            let loan = thread.gives_back(&mut at);
            let loan = loan.filter(|_| !wrong!(AnExitKeepsTheLoan));
            #[cfg(carrick_planted)]
            let loan = if wrong!(ALoanGoesBeforeTheMemory) {
                loan.and_then(|loan| {
                    loan.release(&mut at);
                    None
                })
            } else {
                loan
            };
            let space = self.space.with(&mut at, |now, _| {
                if !wrong!(AnEndForgetsThePeak) {
                    now.most_before = now.most()
                }
                now.space.take()
            });
            if let Some(space) = space {
                goes(&mut at, me, space)
            }
            if let Some(loan) = loan {
                // Whoever waits for that finds nothing of the memory any more.
                if !wrong!(ALoanGoesBeforeTheDrain) {
                    drain_quietly::<S>(&mut at.lend());
                    finishes::<S>(&mut at.lend())
                }
                loan.release(&mut at)
            }
        }
        // All that the thread has dropped ends now, and the program's memory. The process's role tells others of the
        // end. By then a pipe's last writer has gone, and no page counts for this process any more.
        if !wrong!(ThreadsErrandsWait) {
            drain_quietly::<S>(&mut at.lend())
        }
        let mut last = LastOut {
            at,
            of: self,
            kernel: thread.kernel(),
            counts,
        };
        let is_skipped = wrong!(AKilledChildSkipsItsRolesEnd)
            && self.members.with(&mut last.at, |members, _| {
                members.load == Some(Err(StartError::Killed))
            });
        if !is_skipped {
            self.role.ending(&mut last, end)
        }
        // Unless the role has it.
        drop(last.place());
        loop {
            if !wrong!(ClosedBesideErrands) {
                drain_quietly::<S>(&mut last.at.lend())
            }
            // Nobody else could finish what this thread has let go.
            if !ThisCpu::<S>::mine().has_a_rest() || wrong!(AnEndLeavesItsRest) {
                break;
            }
            last.finishes()
        }
        let LastOut { mut at, .. } = last;
        if wrong!(ItsOutputsRingAlone) {
            drain_here::<S>(&mut at.lend())
        }
        if wrong!(NobodyRingsForWhoLeaves) {
            ThisCpu::<S>::here(&mut at).0.host.must_ring.set(false)
        }
        if !wrong!(ClosedBeforeItsRoleEnds) {
            self.closes(&mut at)
        }
        self.container.leave(&mut at, number, end);
        if wrong!(ADrainBeforeTheStack) {
            drain_quietly::<S>(&mut at.lend())
        }
    }
    /// This thread's stack comes on its CPU's list a little later. Whoever hears that the process has closed waits for that: [`gives_soon`].
    fn closes(&self, at: &mut At<'_, Top>) {
        gives_soon::<S>();
        // The lock is open when the count goes.
        drop(self.members.with(at, |members, at| members.close(at)))
    }
    /// For whoever ends a memory: if this process has it, the process ends, and its threads from this one on hear that they stay for
    /// nothing any more, a [few](Sys::TOLD_AT_ONCE) at a time. Says with whom to go on, if there are more.
    ///
    /// Bare: a count of threads that have heard.
    pub(crate) fn ends_with_its_memory(
        &self,
        at: &mut At<'_, ContainerL>,
        memory: &Owners<S>,
        from: ThreadId,
    ) -> (usize, Option<ThreadId>) {
        self.members.with(at, |members, at| {
            let its = members.memory.as_deref();
            let has_it = its.is_some_and(|its| core::ptr::eq(its, memory));
            if !has_it && !wrong!(WhoeverIsThereEndsWithIt) {
                return (0, None);
            }
            let told = members.end(at, Kill::OutOfMemory.as_an_end());
            let (more, next) = members.hear_at_once(at, from);
            (told + more, next)
        })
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
    /// As [`loaded`](Self::loaded), but after a failure it also waits until the process has [`closed`](Self::closed), so all that it had is
    /// back. The answer says why nothing runs. How the process ended doesn't: that is [`How::OutOfMemory`] if there was no memory for the
    /// load, and [`How::Killed`] otherwise, also if its program was a bad one.
    ///
    /// A process fails to load only once, and its one thread goes straight to its end from there. So the second wait is short. If the
    /// time of `until` is over in it, the answer is [`Ended::TimedOut`], although it's known by then that the load has failed. Whoever
    /// asks again hears that.
    pub fn loaded_or_gone(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Result<(), StartError>, Ended> {
        let how = self.loaded(at, me, until)?;
        if how.is_err() && !wrong!(AFailedLoadIsntGoneYet) {
            self.closed(at, me, until)?;
        }
        Ok(how)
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
    /// Ends every other thread of the process, and returns once they have gone. No CPU has their memory any more then, unless another
    /// program has it. It only fails if this one has to go itself: the process is ending, or another of its threads was first with this.
    pub fn narrow(&mut self) -> Result<Sole, Killed> {
        let me = self.thread().id();
        let members = &self.process().members;
        let until = Until::default();
        let Ok::<_, Infallible>(got) = members.wait_unless(
            &mut self.at,
            &self.me,
            Want::Sole(me),
            until,
            |members, at| {
                members.narrow(at, me);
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
        let (old, then) = self.process().changes_space(&mut self.at, new);
        self.enter_new_space();
        OldSpace {
            space: Some(old),
            then,
            loan: self.thread().gives_back(&mut self.at),
        }
    }
    /// Waits until the child has let go of the space that it has, if this thread has made one that it [waits](crate::Maker::Waits)
    /// for. Only a kill ends that earlier. If that space is this thread's own, the child then goes on in it, and it's the child's alone
    /// once this process has left.
    pub fn has_it_back(&mut self) -> Result<(), Killed> {
        let lent = &self.thread().lent;
        match lent.wait(&mut self.at, &self.me, (), Until::default()) {
            Ok(()) => Ok(()),
            Err(Ended::Killed(why)) => {
                #[cfg(carrick_planted)]
                if wrong!(ADeadLenderKeepsTheChild) {
                    lent.wait_prompt(&mut self.at, &self.me, ())
                }
                Err(why)
            }
            Err(Ended::Attention(_) | Ended::TimedOut) => stop(NOT_NAMED),
        }
    }
    /// The process may have more threads again. A kill that has come since [`narrow`](Cx::narrow) stays.
    pub fn reopen(&mut self, sole: Sole) {
        self.is_ours(&sole);
        let members = &self.process().members;
        members.with(&mut self.at, |members, _| members.reopen(sole.spend()))
    }
    pub(crate) fn is_ours(&self, sole: &Sole) {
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
        | StartError::BadMount
        | StartError::SharedPage
        | StartError::Killed => How::Killed,
    };
    End { how, code: 0 }
}

/// Every process has left, and nothing starts any more. Only `Kernel::waits_for_the_last` says so.
pub struct AllHaveLeft(());
impl AllHaveLeft {
    /// A model of the [`Rests`](crate::shown::Rests) has no processes.
    #[cfg(test)]
    pub(crate) const IN_A_MODEL: AllHaveLeft = AllHaveLeft(());
}
impl<S: Sys> Kernel<S> {
    /// How long the threads of this process have had a CPU, those too that have gone, and what else is counted of them.
    pub fn used(&self, process: &Process<S>, at: &mut At<'_, Drain>) -> Usage {
        (self.sched.usage)(&process.account, at)
    }
    /// The same for whoever holds a spinlock, and compares it with what that lock keeps. It looks only at the CPUs that run a thread of this process.
    pub fn used_in_a_hold<H: Spin>(&self, process: &Process<S>, at: &mut At<'_, H>) -> Usage {
        (self.sched.usage_in_a_hold)(&process.account, &mut at.lend())
    }
    /// The owner hears once this process has used so much. It has a lock around this and around [`Process::forgets`], the same one each time.
    ///
    /// A call may come late, as with a [`Timer`](carrick_sync::Timer): the owner looks again at what it waits for.
    pub fn enrol_for<O: Observer<Meter>, H: Spin>(
        &self,
        at: &mut At<'_, H>,
        process: &Process<S>,
        owner: &O::Ref,
        node: fn(&O) -> &Node<Meter, TimerL, S>,
        of: WhichWork,
        when: Ticks,
    ) {
        let ask = process
            .bells
            .gate(of)
            .enrol_for::<O, H>(at, owner, node, Goal { of, when });
        (self.sched.sets_goal)(&process.account, of, ask, &mut at.lend())
    }
    /// All that this process has used, until now. It may have ended.
    pub fn spent(&self, process: &Process<S>, at: &mut At<'_, Drain>) -> Spent {
        Spent {
            usage: self.used(process, at),
            most: process.most_pages(at),
        }
    }
    /// The only way to start a program that no program of its own kind started. Returns before the
    /// program has loaded. Fails with [`StartError::Killed`] once the machine is to stop. A program may still
    /// hear of that, a moment before it is ended itself.
    pub fn launch(
        &'static self,
        at: &mut At<'_, Top>,
        personality: PersonalityName,
        what: Launch<S>,
    ) -> Result<Ref<Process<S>>, StartError> {
        let kind = self.kinds.find(personality);
        let kind = kind.ok_or(StartError::NoPersonality)?;
        let Roles { process, thread } = kind.admit(at, &what)?;
        let container = self.one_more_container(at, what.most_threads)?;
        let begun = self.begins_in(at, &container, process, thread, what.payload);
        if begun.is_err() {
            // Whoever ends the machine may have found it already, and waits until it's empty.
            container.nobody_comes(at)
        }
        begun
    }
    /// The first process of a new container, and its thread.
    fn begins_in(
        &'static self,
        at: &mut At<'_, Top>,
        container: &Ref<Container<S>>,
        process: Ref<dyn ProcessRole<S>>,
        thread: Ref<dyn ThreadRole<S>>,
        payload: Ref<Bytes<S>>,
    ) -> Result<Ref<Process<S>>, StartError> {
        let counts = must(
            container.one_more_thread(),
            "a new container has room for one",
        );
        let space = Space::new_for(at, container.tally())?;
        // Not before the container is there: `end_all`.
        let id = self.id_for_a_launch(at).ok_or(StartError::Killed)?;
        let process = Process::new(
            ProcessId::of(id),
            process,
            space,
            container.clone(),
            None,
            Pages(0),
        );
        let begin = Begin::Load(payload, None);
        let (thread, places) = self.begins_with(at, (process, counts), thread, begin)?;
        container.begin(at, places, &thread)?;
        let program = must(thread.program.as_ref(), "a launch's thread has a program");
        Ok(program.process.clone())
    }
    /// It has nobody yet.
    pub(crate) fn one_more_container(
        &'static self,
        at: &mut At<'_, Top>,
        most_threads: Option<MostThreads>,
    ) -> Result<Ref<Container<S>>, TakeError> {
        let tally = Tally::new(at)?;
        Ref::new(at, self.containers, Container::new(tally, most_threads))
    }
    /// The one way in for every new process: it gets its first thread here, and the places where others will find both. Until
    /// [`Census::add`](crate::container::Census::add) has them, nobody can see it. To give it up, drop both.
    pub(crate) fn begins_with(
        &'static self,
        at: &mut At<'_, Top>,
        (process, counts): (Process<S>, OneThread<S>),
        role: Ref<dyn ThreadRole<S>>,
        begin: Begin<S>,
    ) -> Result<(Ref<Thread<S>>, Places<S>), TakeError> {
        let id = process.id().first_thread();
        let process = match Ref::new(at, self.processes, process) {
            Ok(process) => process,
            Err(why) => {
                if wrong!(AFailedProcessStaysCounted) {
                    #[expect(clippy::mem_forget, reason = "that's the mistake")]
                    core::mem::forget(counts)
                }
                return Err(why);
            }
        };
        let role = Role::Runs(role);
        let program = Program { process, role };
        let places = Places::new(at, counts)?;
        let thread = self.new_thread(at, id, Some(program), begin)?;
        Ok((thread, places))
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
    /// Returns once every process has left, after [`end_all`](Self::end_all). Only for the control thread, which nobody ends.
    ///
    /// A launch that comes too late leaves a container where nobody ever was. It says so itself: [`Container::nobody_comes`].
    pub(crate) fn waits_for_the_last(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> AllHaveLeft {
        let mut last = None;
        while let Some(container) = self.containers.after(&mut at.lend(), last.as_ref()) {
            let ended = container.has_nobody_left(at, me);
            must(ended.ok(), "something ended a wait of the control thread");
            last = Some(container)
        }
        AllHaveLeft(())
    }
    /// This memory ends as a whole, and its programs with it. False if all of it has gone, or if it ends already.
    ///
    /// The [picker](crate::picker) marks one in its own hold.
    #[cfg(test)]
    pub(crate) fn ends_memory(&self, at: &mut At<'_, Top>, memory: &Owners<S>) -> bool {
        let is_news = memory.ends_as_a_whole(at);
        if is_news {
            self.tells_its_programs(at, memory)
        }
        is_news
    }
    /// This memory ends as a whole. So each program that has it ends, and each of their threads is told once this returns.
    ///
    /// It's marked, so nobody joins it any more: whoever would make one more thread or child there hears that it has to go. So
    /// the list only gets shorter meanwhile. A child that is there by then has a higher number than its parent, and this goes by the
    /// numbers. A program that has gone on to another memory lives on, because that one has nothing of it any more.
    ///
    /// Not under any lock, as for [`Container::end`].
    pub(crate) fn tells_its_programs(&self, at: &mut At<'_, Top>, memory: &Owners<S>) {
        let mut last = None;
        while let Some(container) = self.containers.after(&mut at.lend(), last.as_ref()) {
            container.ends_with_a_memory(at, memory);
            last = Some(container)
        }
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

/// Who is in a process, and how far it has come.
///
/// **Who hears of an end.** Somebody marks the end, often under locks of others, so it can't open its own in between. It tells
/// [a few](Sys::TOLD_AT_ONCE), and itself if it's one of them. Whoever leaves tells the next few, in the hold in which it goes. So as long as
/// somebody hasn't heard, somebody is there who has and hasn't left. And each of those leaves: a kill ends every wait but the short ones,
/// and nobody goes back to its program after it. The same goes if one of them wants to be alone.
///
/// If they wait for a host that never answers, the others don't hear before that. Whoever lets a killed thread wait so long
/// (slice 6) has to change that.
pub(crate) struct Members<S: Sys> {
    phase: Phase,
    /// How the load went, once it's over.
    load: Option<Result<(), StartError>>,
    /// The process's own place in the container, from its first thread until its last one has gone. Then its role gets it.
    counts: Option<OneThread<S>>,
    /// All that have come and not gone. Each has a count on the process too, so it takes itself out at the end.
    all: Map<ThreadId, Member<S>, S>,
    /// The stacks of all those, and so of the hidden one too.
    stacks: Held<S>,
    /// So many of them haven't said yet that they go. The hidden one isn't among them, or a program that has one would never end by itself.
    ///
    /// Bare: a count of threads.
    stay: u32,
    /// The [hidden thread](crate::HiddenRole), until it retires. It's in `all`, so whatever ends the others ends it too.
    hidden: Option<ThreadId>,
    /// How the last one that stayed says that the process has ended. Whoever ends it after that changes nothing, but still tells the
    /// others, who may wait for something on their way out.
    own: Option<End>,
    /// Everybody up to here has heard that it has to go, but for the one that wants to be alone. Nobody has while the process is
    /// [`Open`](Phase::Open).
    told: ThreadId,
    /// The memory that the process has, or had until it closed. It hears in the same hold as the threads that the process ends.
    pub(crate) memory: Option<Ref<Owners<S>>>,
    /// The memory has heard that this process has to go.
    has_to_go: bool,
}
/// A thread in the list of its process.
pub(crate) struct Member<S: Sys> {
    thread: Ref<Thread<S>>,
    /// Its place in the container. The process counts for its first thread, and nobody counts a hidden one.
    ///
    /// It isn't in the thread's record, because somebody may have that long after the thread has gone.
    counts: Option<OneThread<S>>,
}
impl<S: Sys> Deref for Member<S> {
    type Target = Ref<Thread<S>>;
    fn deref(&self) -> &Ref<Thread<S>> {
        &self.thread
    }
}
/// Room for one more thread in the list of its process.
pub(crate) type PlaceOfOne<S> = Vacant<ThreadId, Member<S>, S>;
/// Which kind of thread retires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retires {
    OfTheProgram,
    /// It empties its place in the hold in which it goes, or the next program would find a thread that has gone.
    Hidden,
}
/// Whether whoever has retired was the last one.
pub(crate) enum Goes<S: Sys> {
    Others,
    /// It was, and the process has ended like this. What comes along is the process's place in the container.
    Last(End, Option<OneThread<S>>),
}
impl<S: Sys> Members<S> {
    /// Nobody has ended the process.
    fn goes_on(&self) -> bool {
        match self.phase {
            Phase::Open | Phase::Narrowing(_) => true,
            Phase::Ending(_) | Phase::Closed(_) => false,
        }
    }
    fn is_empty(&self) -> bool {
        self.all.starting_at(&ThreadId::NONE).is_none()
    }
    fn has_only(&self, me: ThreadId) -> bool {
        let first = self.all.starting_at(&ThreadId::NONE);
        first.is_some_and(|(first, _)| *first == me) && self.all.starting_at(&me.next()).is_none()
    }
    fn add(&mut self, place: PlaceOfOne<S>, thread: &Ref<Thread<S>>, counts: Option<OneThread<S>>) {
        self.stay += 1;
        self.has_one_more(place, thread, counts)
    }
    fn adds_the_hidden_one(&mut self, place: PlaceOfOne<S>, thread: &Ref<Thread<S>>) {
        if wrong!(TheThreadIsAmongThoseThatStay) {
            self.stay += 1
        }
        self.hidden = Some(thread.id());
        #[cfg_attr(not(carrick_planted), expect(unused_mut, reason = "for a mistake"))]
        let mut counts = None;
        #[cfg(carrick_planted)]
        if wrong!(AHiddenThreadCounts)
            && let Some(program) = &thread.program
        {
            counts = program.process.container.one_more_thread()
        }
        self.has_one_more(place, thread, counts)
    }
    fn hidden(&self) -> Option<&Ref<Thread<S>>> {
        let its = self.all.get(&self.hidden?);
        let its = must(its, "LEAVE: a process names a hidden thread that has gone");
        Some(&its.thread)
    }
    fn has_one_more(
        &mut self,
        place: PlaceOfOne<S>,
        thread: &Ref<Thread<S>>,
        counts: Option<OneThread<S>>,
    ) {
        self.stacks.more(Pages(KernelStack::PAGES));
        let (id, thread) = (thread.id(), thread.clone());
        let twice = self.all.insert(place, id, Member { thread, counts });
        check(twice.is_none(), "two threads have the same number")
    }
    /// The one that runs here just now, if it's one of these.
    fn caller(&self) -> Option<&Ref<Thread<S>>> {
        let (_, any) = self.all.starting_at(&ThreadId::NONE)?;
        let its = self.all.get(&any.runs_here()?)?;
        Some(&its.thread)
    }
    /// The only way to an end, for a kill as for a program's own exit. The first one wins. Says how many threads have heard of it now.
    ///
    /// Whoever calls this hears of it in any case, if it's one of them. So nobody goes back to its program after it has ended it.
    ///
    /// Bare: a count of threads.
    fn end(&mut self, at: &mut At<'_, MembersL>, end: End) -> usize {
        let first = self.goes_on() && !(wrong!(AnExecCantBeKilled) && self.phase != Phase::Open);
        if first {
            self.tells_its_memory(at)
        }
        // It was left out before.
        let alone = match self.phase {
            Phase::Narrowing(one) if !wrong!(TheLoneOneIsForgotten) => {
                self.all.get(&one).map(|its| &its.thread)
            }
            Phase::Narrowing(_) | Phase::Open | Phase::Ending(_) | Phase::Closed(_) => None,
        };
        if first || wrong!(TheSecondEndWins) && !matches!(self.phase, Phase::Closed(_)) {
            let own = self.own.filter(|_| !wrong!(AKillComesTooLate));
            self.phase = Phase::Ending(own.unwrap_or(end))
        }
        let caller = self.caller();
        let any = || {
            let any = self.all.starting_at(&ThreadId::NONE);
            any.map(|(_, any)| &any.thread)
        };
        if end.how == How::OutOfMemory
            && let Some(thread) = caller.or_else(any)
        {
            let noted = if first && self.own.is_none() {
                Noted::Ended
            } else {
                Noted::EndedBefore
            };
            if noted == Noted::Ended || !wrong!(NobodySaysItCameSecond) {
                thread.errand.note(noted)
            }
        }
        if !matches!(self.phase, Phase::Ending(_)) || wrong!(KillTellsNobody) {
            return 0;
        }
        let both = [caller.filter(|_| !wrong!(WhoeverEndsItGoesOn)), alone];
        let told = both.iter().flatten().filter(|one| one.hears(at)).count();
        if !first {
            return told;
        }
        told + self.tells_more(at)
    }
    /// The next few hear that they have to go.
    ///
    /// Bare: a count of threads.
    fn tells_more(&mut self, at: &mut At<'_, MembersL>) -> usize {
        let alone = match self.phase {
            Phase::Narrowing(one) => Some(one),
            Phase::Ending(_) => None,
            Phase::Open | Phase::Closed(_) => return 0,
        };
        let a_few = if wrong!(OneHearsInEachHold) {
            1
        } else {
            S::TOLD_AT_ONCE
        };
        let so_many = if wrong!(AllHearInOneHold) {
            usize::MAX
        } else {
            a_few
        };
        let (mut told, mut left) = (0, so_many);
        while left > 0
            && let Some((&id, thread)) = self.all.starting_at(&self.told.next())
        {
            // One that has heard already counts: it's still here, and tells others as it leaves. The lone one does neither.
            if alone != Some(id) {
                left -= 1;
                told += usize::from(thread.hears(at))
            }
            self.told = id
        }
        if told > 0 {
            S::told_in_one_hold(told);
        }
        told
    }
    /// For a thread that wants to make another one, or a child. If anybody has to go, it's this one too, though perhaps nobody has come
    /// to it yet.
    fn goes_on_with(
        &mut self,
        at: &mut At<'_, MembersL>,
        thread: &Thread<S>,
    ) -> Result<(), Killed> {
        // The same goes if its memory ends, though whoever ends that hasn't come to this process yet. So it ends here.
        let its_memory_ends = self.memory.as_ref().is_some_and(|its| its.ends(at));
        if its_memory_ends && !wrong!(AChildJoinsAMemoryThatEnds) {
            self.end(at, Kill::OutOfMemory.as_an_end());
        }
        if self.phase != Phase::Open && !wrong!(AnUntoldMakerGoesOn) {
            thread.hears(at);
        }
        thread.word().alive()
    }
    fn goes(&mut self, at: &mut At<'_, MembersL>, own: Option<End>) {
        let left = self.stay.checked_sub(1);
        self.stay = must(left, "LEAVE: more threads go than have come");
        if self.stay == 0 {
            self.own = own;
            self.tells_its_memory(at);
            // Nobody else would. This is no end: the phase stays, and `own` counts.
            if wrong!(TheLastOneLooksForAHiddenOne) {
                let _nobody = self.all.starting_at(&ThreadId::NONE);
            }
            if let Some(hidden) = self.hidden()
                && !wrong!(NobodyTellsTheHiddenOne)
            {
                hidden.hears(at);
            }
        }
    }
    /// The process ends, and its memory counts it among those that have to go, once.
    fn tells_its_memory(&mut self, at: &mut At<'_, MembersL>) {
        if let Some(memory) = self.memory.as_ref().filter(|_| !self.has_to_go) {
            memory.has_to_go(at);
            self.has_to_go = true
        }
    }
    /// The next few threads from `from` on hear that they have to go, and that they don't even stay for a last word. Some were killed long
    /// ago, and stand in line for a page of the memory that ends: nobody else tells those, because they neither leave nor tell others.
    ///
    /// Bare: a count of threads.
    fn hear_at_once(&self, at: &mut At<'_, MembersL>, from: ThreadId) -> (usize, Option<ThreadId>) {
        let (mut next, mut told) = (from, 0);
        while let Some((&id, thread)) = self.all.starting_at(&next) {
            if told == S::TOLD_AT_ONCE {
                return (told, Some(id));
            }
            if !wrong!(OnlyTheLivingHearAtOnce) || thread.word().alive().is_ok() {
                thread.hears_at_once(at)
            }
            told += 1;
            next = id.next()
        }
        (told, None)
    }
    /// It isn't in here any more. The first of the two is dropped once the lock is open.
    #[must_use = "the thread is dropped once the lock is open"]
    fn retires(
        &mut self,
        at: &mut At<'_, MembersL>,
        me: ThreadId,
        who: Retires,
    ) -> (Ref<Thread<S>>, Goes<S>) {
        if who == Retires::Hidden && !wrong!(TheOldPlaceStays) {
            self.hidden = None
        }
        let was_alone = self.has_only(me);
        let Member {
            thread: its,
            counts,
        } = must(
            self.all.remove(&me),
            "LEAVE: a thread leaves a process that it isn't in",
        );
        // One step. The process has the container and that has the count, so this is never the last to have it.
        if wrong!(AnEndedThreadStaysCounted) {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            core::mem::forget(counts)
        } else {
            drop(counts)
        }
        if !wrong!(AStackCountsForEver) {
            self.stacks.fewer(Pages(KernelStack::PAGES))
        }
        if !wrong!(WhoLeavesTellsNobody) {
            self.tells_more(at);
        }
        if !was_alone && !wrong!(EverybodyIsTheLast) {
            return (its, Goes::Others);
        }
        if let Some(own) = self.own
            && (self.phase == Phase::Open || wrong!(APlainEndWins))
        {
            self.phase = Phase::Ending(own)
        }
        let counts = if wrong!(AProcessCountsWithItsRecord) {
            None
        } else {
            self.counts.take()
        };
        (its, Goes::Last(self.ending(), counts))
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
    /// `me` is to be the only one. If the process is ending, or another one was first with this, that stays, and `me` has to go too.
    fn narrow(&mut self, at: &mut At<'_, MembersL>, me: ThreadId) {
        let is_second = matches!(self.phase, Phase::Narrowing(_)) && wrong!(BothBecomeAlone);
        if self.phase == Phase::Open || is_second || wrong!(NarrowForgetsAKill) {
            self.phase = Phase::Narrowing(me);
            if !wrong!(NarrowTellsNobody) {
                self.tells_more(at);
            }
        } else if let Some(me) = self.all.get(&me) {
            me.hears(at);
        }
    }
    fn reopen(&mut self, me: ThreadId) {
        if self.phase == Phase::Narrowing(me) || wrong!(ReopenForgetsAKill) {
            self.phase = Phase::Open;
            if !wrong!(AReopenedOneIsNeverTold) {
                self.told = ThreadId::NONE
            }
            // If it wasn't the first thread, it's the process from now on, and that has a place.
            if let Some(its) = self.all.get_mut(&me)
                && !wrong!(AnExecCountsTwice)
            {
                drop(its.counts.take())
            }
        }
    }
    /// Under a mistake.
    #[cfg(carrick_planted)]
    fn all_have_it_back(&self, at: &mut At<'_, MembersL>) {
        let mut last = ThreadId::NONE;
        while let Some((&id, thread)) = self.all.starting_at(&last.next()) {
            thread.lent.with(at, |lent, _| lent.0 = false);
            last = id
        }
    }
    /// Its memory, which has heard of it.
    #[must_use = "the count is dropped once the lock is open"]
    fn close(&mut self, at: &mut At<'_, MembersL>) -> Option<Ref<Owners<S>>> {
        self.phase = Phase::Closed(self.ending());
        let its = self.memory.take();
        if let Some(memory) = &its {
            memory.closes(at)
        }
        its
    }
    /// For the idle check: one that has to go, and doesn't know. That may be if somebody else does, and tells it as it leaves.
    fn forgotten(&self) -> Option<(ThreadId, Finding)> {
        let (alone, why) = match self.phase {
            Phase::Ending(_) => (None, "a process ends, and its thread hasn't heard of it"),
            Phase::Narrowing(one) => (
                Some(one),
                "a thread wants to be alone, and another hasn't heard of it",
            ),
            Phase::Open if self.stay == 0 => {
                let hidden = self.hidden().filter(|its| its.word().alive().is_ok());
                let why = "a program's last thread has gone, and the hidden one hasn't heard of it";
                return hidden.map(|its| (its.id(), Finding(why)));
            }
            Phase::Open | Phase::Closed(_) => return None,
        };
        let mut last = ThreadId::NONE;
        let (mut unaware, mut somebody_knows) = (None, false);
        while let Some((&id, thread)) = self.all.starting_at(&last.next()) {
            if alone == Some(id) && !wrong!(TheLoneOneHasToGoToo) {
                // It stays, so nobody tells it, and it tells nobody.
            } else if thread.word().alive().is_err() {
                somebody_knows = true
            } else if id <= self.told {
                return Some((id, Finding(why)));
            } else {
                unaware = unaware.or(Some(id))
            }
            last = id
        }
        let forgotten = unaware.filter(|_| !somebody_knows);
        forgotten.map(|id| (id, Finding(why)))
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
    type Shared = ();
    type Want = Want;
    type Got = Got;
    const NAME: &'static str = "the members of a process";
    fn ready(&self, _: &(), want: &Want) -> bool {
        match want {
            Want::Loaded => self.load.is_some(),
            Want::Sole(me) => {
                let others_have_left = self.has_only(*me) || wrong!(AloneTooSoon);
                self.phase == Phase::Narrowing(*me) && others_have_left
            }
            Want::Closed => matches!(self.phase, Phase::Closed(_)),
        }
    }
    fn take(&mut self, _: &(), want: &Want) -> Got {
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
    /// The most pages that were in any space that it had before this one.
    most_before: Pages,
}
impl<S: Sys> CurrentSpace<S> {
    fn most(&self) -> Pages {
        let now = self.space.as_ref().map(|space| space.most_pages());
        now.unwrap_or(Pages(0)).max(self.most_before)
    }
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
    /// Proof that this sole thread may stay in a wait on `Space::change` past a kill while
    /// replacing its old address space.
    pub(crate) fn staying(&self) -> carrick_mem::Staying<'_> {
        // SAFETY: `Sole` proves this thread is alone in its process and leaving its old space.
        unsafe { carrick_mem::Staying::new() }
    }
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

/// A program lets go of its space, and of its count on it: [`Space::lets_go`].
fn goes<S: Sys, H: MaySleep>(at: &mut At<'_, H>, me: &Current<'_, S>, space: Ref<Space<S>>) {
    let still = space.lets_go(at);
    one_less(at, me, space, still)
}
/// If no program has the space any more, all that was mapped there goes now, and is on this CPU's list after this. Whoever calls it has that end before it
/// tells anybody that the program has gone.
///
/// Mostly that is the last count on the space too. If not, a CPU has one more, and with it the tables: [`Count::SpaceStays`].
///
/// That is for another CPU, which a thread of the program has left. This one let go before, and may not count what is its own fault. So a
/// kernel for tests stops here if it hasn't.
fn one_less<S: Sys, H: MaySleep>(
    at: &mut At<'_, H>,
    me: &Current<'_, S>,
    space: Ref<Space<S>>,
    still: StillHas,
) {
    // A test has to notice these by something else: what is back, and what a program runs in.
    let later = [wrong!(CpuKeepsADeadSpace), wrong!(OldSpaceStaysActive)];
    let StillHas::Nobody(nobody) = still else {
        return drop(space);
    };
    if cfg!(debug_assertions) && !later.contains(&true) {
        check(
            !space.is_active(),
            "LEAVE: the last program has let go of its space, and this CPU hasn't",
        )
    }
    if !wrong!(WhatWasMappedStaysWithTheSpace) {
        drop(space.empties(at, me, nobody))
    }
    let stays = !Ref::was_last(space) || wrong!(EachSpaceStays);
    if stays && !wrong!(NobodyCountsASpaceThatStays) {
        S::count(Count::SpaceStays)
    }
}

/// What `exec` or an exit has let go of. The parent may be waiting for that.
#[must_use = "a dropped `OldSpace` stops a test build: call `release` or `leaves`"]
pub struct OldSpace<S: Sys> {
    /// Until it's released.
    space: Option<Ref<Space<S>>>,
    /// How it stood with the process as it changed its space.
    then: Owner,
    /// Only if the process's first thread becomes the other program. If another one does, the first has left by now, and its loan
    /// with it.
    loan: Option<Loan<S>>,
}
impl<S: Sys> OldSpace<S> {
    /// The last thread out calls it at a drain point. What was mapped goes now, and the space with the last CPU that still has it.
    pub fn release<H: MaySleep>(self, at: &mut At<'_, H>, me: &Current<'_, S>) {
        if let Some(loan) = self.leaves(at, me) {
            drain_quietly::<S>(&mut at.lend());
            loan.release(at)
        }
    }
    /// What was mapped goes now, and whoever has made this process still waits until the [`Loan`] is released. By then it has to have
    /// [ended](crate::drain_here).
    pub fn leaves<H: MaySleep>(
        mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
    ) -> Option<Loan<S>> {
        let space = self.space.take();
        let mut still = StillHas::AProgram;
        if let Some(space) = &space
            && !wrong!(AnOldSpaceStaysCounted)
        {
            // Whoever becomes another program hasn't been refused anything that it can't live without.
            still = space.owners().becomes_another(at, self.then)
        }
        if wrong!(AnOldSpaceIsKept) {
            // Its count goes all the same. Or the picker may choose this memory, which nobody has any more, and wait for it for ever. Then it's
            // luck whether the test ends: it depends on who finds that there is none left, an `execve` or a page fault.
            if let Some(space) = &space {
                space.owners().closes(at)
            }
            let _for_ever = ManuallyDrop::new(space);
        } else if let Some(space) = space {
            if wrong!(AnExecCountsNoSpaceThatStays) {
                still = StillHas::AProgram
            }
            one_less(at, me, space, still)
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

/// The thread that made this child waits for it: [`Maker::Waits`](crate::Maker::Waits). That goes on until the child lets go of the
/// space that it has, and it's the same whether that is its parent's or a copy.
///
/// So whether two processes have one space is nothing that this can say. A child may have a loan and a copy, or its parent's space and
/// no loan.
///
/// It names that thread and no process. So the parent's other threads go on, and each may wait for a child of its own.
///
/// **The child's first thread has it,** and nobody else takes it from there. It gives it back as it becomes another program, or as it
/// leaves. If the child has more threads, they may still be in the space then: Linux does so (record `clone-vfork`).
#[must_use = "whoever drops a `Loan` leaves a thread asleep for ever: call `release`"]
pub struct Loan<S: Sys> {
    lender: Ref<Thread<S>>,
}
/// The [`Loan`] that a thread has, if somebody waits for its process. Only the thread itself takes it.
pub(crate) struct Borrowed<S: Sys>(Option<Loan<S>>);
impl<S: Sys> Borrowed<S> {
    pub(crate) const NOTHING: Self = Borrowed(None);
    pub(crate) fn is_nothing(&self) -> bool {
        self.0.is_none()
    }
}
impl<S: Sys> carrick_sync::Law for Borrowed<S> {
    /// Nothing waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Thread<S> {
    /// It's the first of a child that `lender` has made, which sleeps until this one gives the loan back. It doesn't run yet, so it can't
    /// do that before.
    pub(crate) fn borrows(&self, at: &mut At<'_, ContainerL>, lender: &Ref<Thread<S>>) {
        lender.lent.with(at, |lent, _| {
            check(!lent.0, "a thread that waits for a child makes another");
            lent.0 = true
        });
        let loan = Loan {
            lender: lender.clone(),
        };
        let before = self.loan.with(at, |its, _| its.0.replace(loan));
        check(before.is_none(), "two wait for one new process")
    }
    /// For this thread itself. What it doesn't release now, nobody ever will.
    pub(crate) fn gives_back<H: Level>(&self, at: &mut At<'_, H>) -> Option<Loan<S>> {
        self.loan.with(at, |its, _| its.0.take())
    }
}
impl<S: Sys> Loan<S> {
    /// The lender goes on. If it has been killed meanwhile, nobody hears of it.
    pub fn release<H: Level>(self, at: &mut At<'_, H>) {
        #[cfg(carrick_planted)]
        if wrong!(ALoanWakesTheProcess)
            && let Some(program) = &self.lender.program
        {
            let its = &program.process.members;
            its.with(at, |members, at| members.all_have_it_back(at))
        }
        self.lender.lent.with(at, |lent, _| lent.0 = false)
    }
}
/// Whether this thread waits until a child lets go of the space that it has. There is one such child at most.
pub(crate) struct Lent(pub(crate) bool);
impl State for Lent {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a child whose maker waits for it";
    fn ready(&self, _: &(), _: &()) -> bool {
        !self.0
    }
    fn take(&mut self, _: &(), _: &()) {}
}
/// No real wait here is prompt, because it is for a program. Only the mistake `ADeadLenderKeepsTheChild` waits so.
#[cfg(carrick_planted)]
impl Prompt for Lent {}

/// The last thread out, after the process has let go of its space.
pub struct LastOut<'a, S: Sys> {
    at: At<'a, Top>,
    of: &'a Process<S>,
    kernel: &'static Kernel<S>,
    counts: Option<OneThread<S>>,
}
impl<S: Sys> LastOut<'_, S> {
    /// Good for any spinlock.
    pub fn at(&mut self) -> At<'_, Drain> {
        self.at.lend()
    }
    /// The place that the process has in its container. It counts until whoever takes it here drops it, so a personality whose ended processes
    /// still count keeps it as long as they do. `None` if somebody has taken it before.
    pub fn place(&mut self) -> Option<OneThread<S>> {
        self.counts.take()
    }
    /// All that the process has used. What this thread still does after it counts for nobody, and the process's clock shows this from now on.
    pub fn spent(&mut self) -> Spent {
        Spent {
            usage: (self.kernel.sched.last_usage)(&self.of.account, &mut self.at.lend()),
            most: self.of.most_pages(&mut self.at),
        }
    }
    /// For long loops: a drain point, a look at the clock, and if this CPU's slice ended, a turn for whoever waits (N21).
    /// No kill ends the loop, because the process is over already, and what is left of it has to go.
    pub fn pauses(&mut self) {
        if wrong!(LastOutKeepsItsCpu) {
            return;
        }
        S::pauses(&mut self.at.lend())
    }
    /// Finishes what the thread has let go, however long that takes. For whoever wants it done before others hear of the end.
    pub fn finishes(&mut self) {
        finishes::<S>(&mut self.at.lend())
    }
}
