//! The thread of a process that no program sees: [`HiddenRole`](crate::HiddenRole).
use crate::{
    ActiveSpace, Cx, HiddenRole, Process, Program, Role, ThisCpu, Thread, drain_here, finishes,
    process::{Goes, Retires},
    thread::Begin,
};
use carrick_mem::{NoFork, Ref, Sys, TakeError};
use carrick_sync::{At, Current, Killed, Top};
use carrick_wire::{Doing, check, must, stop, wrong};

#[cfg(carrick_planted)]
use crate::Kill;

impl<S: Sys> Cx<'_, S> {
    /// This process's hidden thread. If it has none yet, one begins here, and `role` makes what it does. Another thread may do the same just
    /// now. Then both get the same one, and the other `role` is dropped.
    ///
    /// If this fails, nothing has begun. As for a [`sibling`](Cx::sibling), that is for want of memory, or because this thread has to go itself.
    pub fn hidden_one(
        &mut self,
        role: impl FnOnce(
            &mut At<'_, Top>,
            &Current<'_, S>,
        ) -> Result<Ref<dyn HiddenRole<S>>, TakeError>,
    ) -> Result<Ref<Thread<S>>, NoFork> {
        if let Some(its) = self.process().hidden(&mut self.at) {
            return Ok(its);
        }
        let begin = Begin::Hidden(self.kernel().one_more_unseen());
        let role = Role::Hidden(role(&mut self.at, &self.me)?);
        let (thread, place) = self.one_more(role, begin)?;
        let (process, maker) = (self.process(), self.thread());
        Ok(process.gets_a_hidden_one(&mut self.at, place, maker, &thread)?)
    }
}

/// The hidden thread in the middle of what it does.
pub struct Hidden<'a, S: Sys> {
    pub at: At<'a, Top>,
    pub me: Current<'a, S>,
    /// Its program's memory.
    pub space: ActiveSpace<S>,
    process: &'a Ref<Process<S>>,
}
impl<'a, S: Sys> Hidden<'a, S> {
    pub fn process(&self) -> &'a Ref<Process<S>> {
        self.process
    }
    /// As [`Cx::breathe`].
    pub fn breathe(&mut self) -> Result<(), Killed> {
        S::pauses(&mut self.at.lend());
        if wrong!(TheHiddenOneIsDeaf) {
            return Ok(());
        }
        self.me.word().alive()
    }
}
impl<S: Sys> Thread<S> {
    /// From its first step to its last. It never says that it [goes](Process::goes), nor how the process has ended. That's for the program's own
    /// threads. But it may be the last one out.
    pub(crate) fn lives_hidden(this: &Ref<Self>, mut at: At<'_, Top>, me: Current<'_, S>) {
        let program = must(
            this.program.as_ref(),
            "a hidden thread belongs to a process",
        );
        let Program { process, role } = program;
        let Role::Hidden(role) = role else {
            stop("LEAVE: a program's thread lives as a hidden one")
        };
        let mut hidden = Hidden {
            space: ActiveSpace::enter(this, &mut at, process),
            at,
            me,
            process,
        };
        role.lives(&mut hidden);
        let Hidden {
            mut at, me, space, ..
        } = hidden;
        let has_to_go = me.word().alive().is_err();
        check(
            has_to_go,
            "LEAVE: a hidden thread goes, and nobody has ended it",
        );
        S::is_about(Doing::Leaves);
        // What it let go of is news for others. They hear of it before anybody hears that this one has gone.
        drain_here::<S>(&mut at.lend());
        if ThisCpu::<S>::mine().has_a_rest() {
            finishes::<S>(&mut at.lend())
        }
        #[cfg(carrick_planted)]
        if wrong!(TheHiddenOneCallsEnd) {
            process.end(&mut at, Kill::Asked)
        }
        if wrong!(TheHiddenOneGoesLikeAnyThread) {
            process.goes(&mut at, None)
        }
        space.leave(this, &mut at);
        if let Goes::Last(end, counts) = process.retires(&mut at, this.id(), Retires::Hidden) {
            process.last_out(at, &me, this, (end, counts))
        }
    }
}
