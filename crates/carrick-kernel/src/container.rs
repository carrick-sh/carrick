//! Everything that one launch has started: its first process, and all that came from a fork in it.
use crate::{Kill, Process, Thread, ThreadId};
use carrick_mem::{Map, Pooled, Ref, Sys, Vacant};
use carrick_sync::{At, ContainerL, Current, Drain, Ended, Gate, Level, State, Top, Until};
use carrick_wire::{End, check, must};

/// Every process is in one, from before its first step until its very last act. A launch makes one, and a fork
/// stays in its parent's. It ends with its first process, and then everybody else in it is killed.
///
/// Nobody can take it away under its members, because each has a count on it. The two would keep each other for
/// ever. So a process that leaves takes itself out of the census, and one that never got in isn't in there.
pub struct Container<S: Sys> {
    pub(crate) census: Gate<Census<S>, ContainerL, S>,
}
impl<S: Sys> Container<S> {
    /// The last act of a process.
    pub(crate) fn leave(&self, at: &mut At<'_, Top>, id: ThreadId, end: End) {
        let gone = self.census.with(at, |census, _| {
            census.end = census.end.or(Some(end));
            census.all.remove(&id)
        });
        drop(must(gone, "whoever leaves was in it"))
    }
    pub(crate) fn new() -> Self {
        Container { census: Gate::new(Census { all: Map::new(), end: None, ended: false }) }
    }
    /// Kills everybody in it, however many they are, in one hold of its lock. So nobody can fork out of it: a
    /// child is in it by then and dies too, or its parent has been told, and [`commit`](crate::ForkReady::commit)
    /// sees that. Whoever has ended by itself before keeps its own end.
    ///
    /// Not under any lock of a process in it. When its first process ends, that one's last thread calls this
    /// once it holds nothing.
    pub fn end<H: Level>(&self, at: &mut At<'_, H>, why: Kill) {
        self.census.with(at, |census, at| {
            census.ended = true;
            let mut next = census.all.starting_at(&ThreadId(0));
            while let Some((id, process)) = next {
                process.end(at, why);
                next = census.all.starting_at(&ThreadId(id.0 + 1))
            }
        })
    }
    /// Waits until the last process has left, and says how the first one ended. It's for others: a thread in here
    /// would wait for itself.
    pub fn empty(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<End, Ended> {
        self.census.wait(at, me, (), until)
    }
}
impl<S: Sys> Pooled for Container<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        check(self.census.with(at, |census, _| census.all.starting_at(&ThreadId(0)).is_none()), "somebody is in it")
    }
}

/// Who is in a container.
pub(crate) struct Census<S: Sys> {
    /// By the number of each one's first thread, which nobody gets twice.
    all: Map<ThreadId, Ref<Process<S>>, S>,
    /// How the first process ended, once it has.
    end: Option<End>,
    /// Somebody has ended it. A launch looks here before it adds its first process, because the machine may have
    /// stopped by then. A fork asks its parent, who is in here and has been told.
    pub(crate) ended: bool,
}
impl<S: Sys> Census<S> {
    /// The process of `thread` is in here from now on, and the thread will run. Whoever ends the container then
    /// finds the process here, and the thread in the process.
    pub(crate) fn add(
        &mut self,
        at: &mut At<'_, ContainerL>,
        place: Vacant<ThreadId, Ref<Process<S>>, S>,
        thread: &Ref<Thread<S>>,
    ) {
        let program = must(thread.program.as_ref(), "it has one");
        self.all.insert(place, thread.id(), program.process.clone());
        program.process.begin(at, thread.clone());
        let stack = must(thread.take_stack(at), "it has one until now");
        Thread::start_soon(thread, at, stack)
    }
}
impl<S: Sys> State for Census<S> {
    /// That nobody is in it any more.
    type Want = ();
    /// How the first one ended.
    type Got = End;
    const NAME: &'static str = "the last process of a container";
    fn ready(&self, (): &()) -> bool {
        self.end.is_some() && self.all.starting_at(&ThreadId(0)).is_none()
    }
    fn take(&mut self, (): &()) -> End {
        must(self.end, "`ready` said so")
    }
}
