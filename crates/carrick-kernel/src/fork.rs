//! A process that begins as a copy of another. The core knows no parent, no number and no signal: those are the
//! personality's.
//!
//! | Step | Who | What a kill does there |
//! |---|---|---|
//! | make everything that can fail | [`Cx::fork`] | nobody can see the child. Drop it |
//! | may it be there at all? | [`ForkReady::commit`] asks the personality, which holds its family's lock | as above |
//! | whoever made it waits for it, if that is asked | the same call, once nothing can fail | as in the next step |
//! | it is in the container, and will run | the same call, and so in the same hold | this step sees it, or the child is there and hears it too |
//! | its family knows it | the personality, in the same hold | it finds both |
use crate::{
    Begin, Copied, Cx, Description, Process, Program, Role, Roles, Thread, ThreadRole,
    container::Places,
    process::{PlaceOfOne, ProcessId},
};
use carrick_arch::{Arch, Pages};
use carrick_mem::{Goes, NoFork, OneThread, Part, Ref, Space, Sys, TakeError, Vacant};
use carrick_sync::{At, Drain, Killed, Spin};
use carrick_wire::{StartError, must, wrong};
use core::mem::ManuallyDrop;

/// A whole second process that nobody can see, and all the memory that its commit needs.
///
/// To give it up, drop it, under any lock. No container and no family knows it. But the kernel's own lists have its
/// process and its thread, as they have every other one. So whoever walks those may find a process that has no thread
/// yet, and must not end it. Its stack is in the thread until that is queued, and goes back with it. So does all that
/// its roles hold, in their [`Pooled::last`](carrick_mem::Pooled::last).
///
/// It doesn't lend its process or its thread. So a family can't know a child that may never run.
#[must_use = "a child that nobody commits never was"]
pub struct ForkReady<'a, S: Sys> {
    /// Whose copy it is, for the last look whether that one lives.
    parent: &'a Ref<Thread<S>>,
    child: Ref<Thread<S>>,
    /// Its own in the container, and its thread's in it.
    places: Places<S>,
    maker: Maker,
}
/// What the thread that makes a child does once that is there. Whether the child has a memory of its own is another question, and says
/// nothing about this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Maker {
    /// Both run.
    GoesOn,
    /// It waits until the child's first thread lets go of the memory that it has, whosever that is: [`has_it_back`](Cx::has_it_back).
    /// The child has a [`Loan`](crate::Loan) for that.
    Waits,
}
/// Both halves of a child that is in its container and will run, for the family that it belongs to.
///
/// The types can't see a family. So whoever commits also makes the child known, in the same hold. Otherwise it
/// runs, and nobody ever finds it.
#[must_use = "a child that nobody knows: tell its family, in this same hold"]
pub struct Forked<S: Sys> {
    pub process: Ref<Process<S>>,
    /// To [`post`](Thread::post) to.
    pub thread: Ref<Thread<S>>,
}

#[cfg(carrick_planted)]
impl<S: Sys> Process<S> {
    /// For whoever has committed this child, and holds nothing any more.
    pub fn is_counted_too_late(&self, at: &mut At<'_, carrick_sync::Top>) {
        if wrong!(ASpaceIsCountedTooLate) {
            self.current_space(at).is_for_one_more(at)
        }
    }
}

impl<'a, S: Sys> Cx<'a, S> {
    /// A copy of this program: its memory, its vector state, and its registers as `change` leaves them. It goes
    /// into the same container. If this fails, `child` is dropped, and nothing has changed.
    ///
    /// `goes` says for each mapping whether the child has it too. If there may not be memory for all of it once more, it's
    /// [`NoFork::NoMemory`]. If the container has as many threads and processes as it [may](crate::Launch::most_threads), it's
    /// [`NoFork::TooMany`], before anything has been made or copied.
    pub fn fork(
        &mut self,
        child: Roles<S>,
        goes: impl FnMut(&Part) -> Goes,
        change: impl FnOnce(&mut <S::A as Arch>::Regs),
    ) -> Result<ForkReady<'a, S>, NoFork> {
        self.fork_with(child, goes, Maker::GoesOn, |regs, _| change(regs), |_| ())
    }
    /// As [`fork`](Cx::fork), but `maker` says whether this thread goes on beside the child, and `change` also gets the vector state,
    /// where the thread pointer is. It also runs `beside` inside the same hold of
    /// [`Space::change`](carrick_mem::Space::change) once the memory has been copied.
    /// `beside` runs at [`Drain`], so it cannot sleep, allocate, or fail.
    pub fn fork_with(
        &mut self,
        child: Roles<S>,
        goes: impl FnMut(&Part) -> Goes,
        maker: Maker,
        change: impl FnOnce(&mut <S::A as Arch>::Regs, &mut <S::A as Arch>::Extra),
        beside: impl FnOnce(&mut At<'_, Drain>),
    ) -> Result<ForkReady<'a, S>, NoFork> {
        #[cfg(carrick_planted)]
        if wrong!(AForkTakesFiveMore) {
            self.turns_for_nothing(5)
        }
        let counts = self.one_more_process()?;
        let copied = self.copied(change)?;
        let space = self
            .space
            .duplicate_with(&mut self.at, &self.me, goes, beside)?;
        let maker = if wrong!(ACopysMakerGoesOn) {
            Maker::GoesOn
        } else {
            maker
        };
        self.finish_child(copied, space, child, (maker, counts))
    }
    /// As [`fork`](Cx::fork), but the child has this program's own memory, until it becomes another program or ends. Both have a count
    /// on the space. There is only one memory, so nothing in it is promised once more.
    ///
    /// If both are on one stack too, the program can't go on beside its child. Then `maker` has to say so.
    pub fn lend(
        &mut self,
        child: Roles<S>,
        maker: Maker,
        change: impl FnOnce(&mut <S::A as Arch>::Regs, &mut <S::A as Arch>::Extra),
    ) -> Result<ForkReady<'a, S>, NoFork> {
        #[cfg(carrick_planted)]
        if wrong!(AForkTakesFiveMore) {
            self.turns_for_nothing(5)
        }
        let counts = self.one_more_process()?;
        let copied = self.copied(change)?;
        let space = if !wrong!(ALentSpaceIsACopy) {
            if wrong!(ABorrowerCountsTooEarly) {
                self.space.is_for_one_more(&mut self.at)
            }
            self.space.share()
        } else {
            self.space
                .duplicate(&mut self.at, &self.me, |_| Goes::Too)?
        };
        self.finish_child(copied, space, child, (maker, counts))
    }
    /// A process that begins empty, in this one's container: it has nothing of this program's memory or registers, and its first
    /// thread [loads](ThreadRole::load) what the description says, as after [`Kernel::launch`](crate::Kernel::launch). It may run where
    /// this thread may.
    ///
    /// No personality is asked whether it may be. The caller has made the roles, and gives them what the child has of its maker, such
    /// as streams or an image. If this fails, both arguments are dropped, and nothing has changed.
    ///
    /// Whoever calls this
    /// 1. makes room for its own answer first, such as the places of the handles that it gives out;
    /// 2. [commits](ForkReady::commit) under the lock of its family;
    /// 3. waits in [`Process::loaded_or_gone`], and gives nothing out before that has said that the program is there.
    ///
    /// The child's [`ending`](crate::ProcessRole::ending) runs once, also if it never loads. But for a child that is dropped here, or that `commit`
    /// refuses, it never runs. Only [`Pooled::last`](carrick_mem::Pooled::last) does then, so a circle between the child's roles and somebody else is
    /// closed after `commit` has agreed, in the same hold.
    pub fn launch_inside(
        &mut self,
        child: Roles<S>,
        what: Description<S>,
    ) -> Result<ForkReady<'a, S>, NoFork> {
        let counts = self.one_more_process()?;
        let space = if wrong!(AnInsideLaunchHasItsMakersMemory) {
            self.space.share()
        } else {
            let container = self.process().container().clone();
            Space::new_for(&mut self.at, container.tally())?
        };
        let (payload, held) = what.into_parts();
        let loaded = wrong!(AnInsideLaunchCountsAsLoaded).then_some(Ok(()));
        let begin = Begin::Load(payload, Some(held));
        let has = if wrong!(AnInsideLaunchHasItsMakersMost) {
            self.process().most_pages(&mut self.at)
        } else {
            Pages(0)
        };
        let ready = self.child(begin, space, child, (loaded, has), counts)?;
        #[cfg(carrick_planted)]
        if wrong!(AnInsideLaunchBorrows) {
            let maker = Maker::Waits;
            return Ok(ForkReady { maker, ..ready });
        }
        Ok(ready)
    }
    /// What a copy of this thread begins with. A function of its own, so that nothing of it lies on the stack any more when the child is made
    /// (STACK).
    #[inline(never)]
    fn copied(
        &mut self,
        change: impl FnOnce(&mut <S::A as Arch>::Regs, &mut <S::A as Arch>::Extra),
    ) -> Result<Ref<Copied<S>>, TakeError> {
        let (kernel, regs) = (self.kernel(), self.regs().clone());
        Copied::with(&mut self.at, kernel, &regs, change)
    }
    /// The place of a child in the container, before anything else of it. It goes back wherever the child isn't to be.
    fn one_more_process(&self) -> Result<OneThread<S>, NoFork> {
        let container = self.process().container();
        container.one_more_thread().ok_or(NoFork::TooMany)
    }
    fn finish_child(
        &mut self,
        copied: Ref<Copied<S>>,
        space: Ref<Space<S>>,
        child: Roles<S>,
        (maker, counts): (Maker, OneThread<S>),
    ) -> Result<ForkReady<'a, S>, NoFork> {
        let loaded = if wrong!(CopyNeverLoads) {
            None
        } else {
            Some(Ok(()))
        };
        // A copy brings its pages as its program touches them, but all of them are the child's.
        let mut has = if !wrong!(AChildBeginsWithItsParentsMost) {
            self.space.pages_now()
        } else {
            self.process().most_pages(&mut self.at)
        };
        if wrong!(AChildBeginsWithNothing) {
            has = Pages(0)
        }
        let begin = Begin::Copy(copied);
        let ready = self.child(begin, space, child, (loaded, has), counts)?;
        Ok(ForkReady { maker, ..ready })
    }
    /// A second process with all that its commit needs, however it begins. `loaded` and `has` are what it counts as from the start: how
    /// its load went, if there is none any more, and how much memory it has.
    fn child(
        &mut self,
        begin: Begin<S>,
        space: Ref<Space<S>>,
        child: Roles<S>,
        (loaded, has): (Option<Result<(), StartError>>, Pages),
        counts: OneThread<S>,
    ) -> Result<ForkReady<'a, S>, NoFork> {
        let kernel = self.kernel();
        #[cfg_attr(
            not(carrick_planted),
            expect(unused_mut, reason = "only a mistake changes it")
        )]
        let mut container = self.process().container().clone();
        #[cfg(carrick_planted)]
        if wrong!(AnInsideLaunchGetsAContainer) && matches!(begin, Begin::Load(..)) {
            container = kernel.one_more_container(&mut self.at, None)?
        }
        let id = kernel.next_id(&mut self.at);
        let process = Process::new(
            ProcessId::of(id),
            child.process,
            space,
            container,
            loaded,
            has,
        );
        #[cfg(carrick_planted)]
        if wrong!(AChildNamesItsParentsHiddenOne) {
            let parent = self.process();
            process.names_the_hidden_one_of(&mut self.at, parent)
        }
        if wrong!(FirstChildLeavesAPiece) && id.0 == self.thread().id().0 + 1 {
            let _for_ever = ManuallyDrop::new(self.copied(|_, _| ())?);
        }
        let is_anywhere = wrong!(AnInsideLaunchRunsAnywhere) && matches!(begin, Begin::Load(..));
        let (child, places) =
            kernel.begins_with(&mut self.at, (process, counts), child.thread, begin)?;
        // Copy the maker's affinity mask BEFORE the child can be found or started (review point 2).
        if !is_anywhere {
            (kernel.sched.inherits)(child.seat(), self.thread().seat(), &mut self.at.lend())
        }
        Ok(ForkReady {
            parent: self.thread(),
            child,
            places,
            maker: Maker::GoesOn,
        })
    }
    /// Another thread of this process, with a copy of this one's registers and vector state as `change` leaves them. It has all that the
    /// process has. If this fails, `role` is dropped, and nothing has changed.
    pub fn sibling(
        &mut self,
        role: Ref<dyn ThreadRole<S>>,
        change: impl FnOnce(&mut <S::A as Arch>::Regs, &mut <S::A as Arch>::Extra),
    ) -> Result<SiblingReady<'a, S>, NoThread> {
        let container = self.process().container();
        let counts = container.one_more_thread().ok_or(NoThread::TooMany)?;
        let copied = self.copied(change)?;
        let (thread, place) = match self.one_more(Role::Runs(role), Begin::Copy(copied)) {
            Ok(both) => both,
            Err(why) => {
                if wrong!(AFailedThreadStaysCounted) {
                    #[expect(clippy::mem_forget, reason = "that's the mistake")]
                    core::mem::forget(counts)
                }
                return Err(why.into());
            }
        };
        Ok(SiblingReady {
            maker: self.thread(),
            thread,
            place,
            counts,
        })
    }
    /// A thread for this process that nobody can see yet, and its place there.
    pub(crate) fn one_more(
        &mut self,
        role: Role<S>,
        begin: Begin<S>,
    ) -> Result<(Ref<Thread<S>>, PlaceOfOne<S>), TakeError> {
        let kernel = self.kernel();
        let place = Vacant::new(&mut self.at)?;
        let program = Program {
            process: self.process().clone(),
            role,
        };
        let id = kernel.next_id(&mut self.at);
        let thread = match kernel.new_thread(&mut self.at, id, Some(program), begin) {
            Ok(thread) => thread,
            Err(why) => {
                if wrong!(AThreadsPlaceStays) {
                    #[expect(clippy::mem_forget, reason = "that's the mistake")]
                    core::mem::forget(place)
                }
                return Err(why);
            }
        };
        // Copy the maker's affinity mask BEFORE the thread can be found or started (review point 2).
        (kernel.sched.inherits)(thread.seat(), self.thread().seat(), &mut self.at.lend());
        if !wrong!(ASiblingIsAChilds) {
            thread.errand.is_beside(&self.thread().errand)
        }
        Ok((thread, place))
    }
}
/// Why there is no second thread. Nothing has begun.
#[derive(Debug)]
pub enum NoThread {
    NoMemory,
    /// The container has as many threads and processes as it [may](crate::Launch::most_threads).
    TooMany,
    /// The maker has to go.
    Killed(Killed),
}
impl From<TakeError> for NoThread {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoThread::NoMemory,
            TakeError::Killed(why) => NoThread::Killed(why),
        }
    }
}
/// A second thread for a process, that nobody can see, and all the memory that its commit needs.
///
/// To give it up, drop it, under any lock, as a [`ForkReady`]. Its process doesn't know it, and what its role holds goes back in the
/// role's [`Pooled::last`](carrick_mem::Pooled::last).
#[must_use = "a thread that nobody commits never was"]
pub struct SiblingReady<'a, S: Sys> {
    maker: &'a Ref<Thread<S>>,
    thread: Ref<Thread<S>>,
    /// Its own in the process.
    place: PlaceOfOne<S>,
    /// And in the container.
    counts: OneThread<S>,
}
impl<S: Sys> SiblingReady<'_, S> {
    /// The thread is there from now on, and runs once this CPU has opened its last spinlock. So what the caller still does in this hold
    /// comes before the thread's first step.
    ///
    /// `look` is as for [`ForkReady::commit`], and so is what is said there about the lock that the caller holds. Otherwise it's refused
    /// only if the maker has to go: somebody has ended the process, or another thread of it is about to be [alone](Cx::narrow). Then
    /// there never was a thread, and the maker has been killed.
    pub fn commit<H: Spin, E: From<Killed>>(
        self,
        at: &mut At<'_, H>,
        look: impl FnOnce(&mut At<'_, H>) -> Result<(), E>,
    ) -> Result<Ref<Thread<S>>, E> {
        let SiblingReady {
            maker,
            thread,
            place,
            counts,
        } = self;
        look(at)?;
        let program = must(thread.program.as_ref(), "a program's thread has one");
        program.process.joins(at, (place, counts), maker, &thread)?;
        Ok(thread)
    }
}
impl<S: Sys> ForkReady<'_, S> {
    /// The child is there from now on, and runs once this CPU has opened its last spinlock. So what the caller
    /// still does in this hold comes before the child's first step.
    ///
    /// `look` runs first, and may refuse. Is there news for the whole family that this child would miss, because it
    /// was told before the child was there? The core can't know, so it asks. Whoever has no such news passes
    /// `|_| Ok::<_, Killed>(())`.
    ///
    /// Otherwise it only fails if the parent has been killed. Either way there never was a child. A container that
    /// ends may not have come to the parent yet. Then the parent is killed here, so the look at it finds that too.
    ///
    /// **Whoever calls this has to hold the lock under which news goes round the family,** from before this call until
    /// the child is known. No type says so, because the core doesn't know that lock. Under a later one, such as that
    /// of one process's own news, this builds. Then somebody may tell the family between the look and the moment when
    /// the child is known, and the child never hears.
    pub fn commit<H: Spin, E: From<Killed>>(
        self,
        at: &mut At<'_, H>,
        look: impl FnOnce(&mut At<'_, H>) -> Result<(), E>,
    ) -> Result<Forked<S>, E> {
        let ForkReady {
            parent,
            child,
            places,
            maker,
        } = self;
        match look(at) {
            Err(_) if wrong!(RefusalIsIgnored) => {}
            looked => looked?,
        }
        let program = must(child.program.as_ref(), "a copy of a program is one");
        let process = program.process.clone();
        process.container().census.with(at, |census, at| {
            if !wrong!(JoinsWhileEnding) {
                census.tell(at, parent)
            }
            if !wrong!(CommitsBesideAKill) {
                let program = must(parent.program.as_ref(), "whoever forks has a program");
                program.process.goes_on_with(at, parent)?
            }
            #[cfg(carrick_planted)]
            if wrong!(OnlyTheFirstForks) && !census.is_the_first(parent) {
                return Err(Killed::for_nothing());
            }
            if maker == Maker::Waits {
                child.borrows(at, parent)
            }
            census.add(at, places, &child);
            #[cfg(carrick_planted)]
            if wrong!(ASpaceIsCountedTooLate) {
                let space = process.current_space(at);
                let _nobody_has_it = space
                    .owners()
                    .becomes_another(at, carrick_mem::Owner::GoesOn);
            }
            Ok(())
        })?;
        Ok(Forked {
            process,
            thread: child,
        })
    }
}
