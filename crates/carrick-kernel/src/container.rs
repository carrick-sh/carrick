//! Everything that one launch has started: its first process, and all that came from a fork in it.
use crate::{
    AllIdle, Finding, Kill, Process, Thread, ThreadId,
    process::{PlaceOfOne, ProcessId},
};
use carrick_mem::{
    Map, MostThreads, Nr, OneThread, Owners, Pooled, Ref, Sys, TakeError, Tally, Vacant,
};
use carrick_sync::{At, ContainerL, Current, Drain, Ended, Gate, Owed, State, Top, Until};
use carrick_wire::{End, StartError, check, must, stop, wrong};

/// Tells a container from all others, as long as the machine lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContainerNr(Nr);

/// Every process is in one, from before its first step until its very last act. A launch makes one, and a fork
/// stays in its parent's. It ends with its first process, and then everybody else in it is killed.
///
/// Nobody can take it away under its members, because each has a count on it. The two would keep each other for
/// ever. So a process that leaves takes itself out of the census, and one that never got in isn't in there.
pub struct Container<S: Sys> {
    pub(crate) census: Gate<Census<S>, ContainerL, S>,
    nr: ContainerNr,
    owed: Owed<S>,
    /// How much memory it uses.
    tally: Ref<Tally<S>>,
    /// `None` is no limit. Whoever launched it has said so, and nobody changes it.
    most_threads: Option<MostThreads>,
}
/// So many threads are killed in one hold of the lock, or a few more: the last process may bring as many as an end
/// [tells at once](Sys::TOLD_AT_ONCE). Every other CPU may be waiting for that: for 16 µs if they
/// all sleep, and for 0.6 ms if 2,000 of them go in one hold (KVM, a Ryzen 9 7950X3D). Fewer at once gain little.
const AT_ONCE: usize = 16;

/// All that a new process needs so that others find it: a place in the container, and one in the process for its first thread.
pub(crate) struct Places<S: Sys> {
    process: Vacant<ProcessId, Ref<Process<S>>, S>,
    thread: PlaceOfOne<S>,
    /// The process counts from before it's there.
    counts: OneThread<S>,
}
impl<S: Sys> Places<S> {
    pub(crate) fn new(at: &mut At<'_, Top>, counts: OneThread<S>) -> Result<Self, TakeError> {
        Ok(Places {
            process: Vacant::new(at)?,
            thread: Vacant::new(at)?,
            counts,
        })
    }
}

impl<S: Sys> Container<S> {
    /// Nobody is in it yet.
    pub(crate) fn new(tally: Ref<Tally<S>>, most_threads: Option<MostThreads>) -> Self {
        Container {
            census: Gate::new(Census {
                all: Map::new(),
                first: First::Comes,
                ended: None,
            }),
            nr: ContainerNr(Nr::new::<S>()),
            owed: Owed::new(),
            tally,
            most_threads,
        }
    }
    /// For whoever holds frames for a program in here, and for whoever asks how many that are.
    pub fn tally(&self) -> &Ref<Tally<S>> {
        &self.tally
    }
    /// A place for one more thread or process of it. `None` if it has as many as it [may](crate::Launch::most_threads).
    pub(crate) fn one_more_thread(&self) -> Option<OneThread<S>> {
        Tally::one_more_thread(&self.tally, self.most_threads)
    }
    /// Tells this container from all others, as long as the machine lives.
    pub fn number(&self) -> ContainerNr {
        self.nr
    }
    /// The latest moment that any of its programs has heard of, for its page with the time. Whoever tells one that a moment has come notes it here
    /// first: [`carrick_sync::Timed`].
    pub fn owed(&self) -> &Owed<S> {
        #[cfg(carrick_planted)]
        #[expect(
            clippy::disallowed_types,
            reason = "the mistake is one word for all of a kind, and a static can't have that kind"
        )]
        if wrong!(OneMomentForAll) {
            use core::{
                ptr::null_mut,
                sync::atomic::{AtomicPtr, Ordering::Relaxed},
            };
            static FIRST: AtomicPtr<()> = AtomicPtr::new(null_mut());
            let own = (&raw const self.owed).cast_mut().cast();
            let first = FIRST.compare_exchange(null_mut(), own, Relaxed, Relaxed);
            // SAFETY: the test that wants this keeps its first container until the end.
            return unsafe { &*first.map_or_else(|first| first, |_| own).cast() };
        }
        &self.owed
    }
    /// Its first process, which will run from now on. If somebody has ended the container before that, there
    /// never was one.
    pub(crate) fn begin(
        &self,
        at: &mut At<'_, Top>,
        places: Places<S>,
        thread: &Ref<Thread<S>>,
    ) -> Result<(), StartError> {
        self.census.with(at, |census, at| {
            if census.ended.is_some() && !wrong!(StartsInWhatHasEnded) {
                return Err(StartError::Killed);
            }
            census.add(at, places, thread);
            Ok(())
        })
    }
    /// Its launch has failed, so nobody will ever be in it.
    pub(crate) fn nobody_comes(&self, at: &mut At<'_, Top>) {
        if wrong!(AFailedLaunchSaysNothing) {
            return;
        }
        self.census.with(at, |census, _| {
            let is_new = census.first == First::Comes;
            check(is_new, "a launch fails, and its first process is there");
            census.first = First::NeverCame
        })
    }
    /// Kills everybody in it, and returns once each has been told. Whoever has ended by itself before keeps its own
    /// end. If somebody else has begun with this already, the container has ended for their reason, and so does
    /// everybody in it.
    ///
    /// There may be thousands, so they go in portions, each in a hold of its own. It's marked first, and nobody
    /// joins what is marked. So the list only gets shorter meanwhile, however fast they fork, and a launch whose
    /// first process comes later hears of it. A child that is in it by then dies too: its number is higher than
    /// its parent's, and this goes by the numbers.
    ///
    /// Not under any lock: there is one under all of them, and the portions would be one long hold.
    pub fn end(&self, at: &mut At<'_, Top>, why: Kill) {
        let mut next = Some(ProcessId::NONE);
        while let Some(from) = next {
            if wrong!(EndsOnePortion) && from != ProcessId::NONE {
                return;
            }
            next = self.census.with(at, |census, at| {
                let first = *census.ended.get_or_insert(why);
                let why = if wrong!(EachEndHasItsReason) {
                    why
                } else {
                    first
                };
                let (mut from, mut told, mut all) = (from, 0, 0);
                while told < AT_ONCE {
                    let (number, process) = census.all.starting_at(&from)?;
                    // One that has nobody to tell takes its time too.
                    let threads = process.ends_with_all(at, why).max(1);
                    told += if wrong!(AContainerCountsProcesses) {
                        1
                    } else {
                        threads
                    };
                    all += threads;
                    // Here, because the last portion ends in the middle of the loop.
                    check(
                        all <= 3 * AT_ONCE,
                        "LEAVE: the end of a container tells too many threads in one hold",
                    );
                    from = number.next()
                }
                Some(from)
            })
        }
    }
    /// Ends each process in here that has this memory. A hold tells as few threads as in [`end`](Container::end), and looks at as few
    /// processes.
    pub(crate) fn ends_with_a_memory(&self, at: &mut At<'_, Top>, memory: &Owners<S>) {
        let mut next = Some((ProcessId::NONE, ThreadId::NONE));
        while let Some(from) = next {
            next = self.census.with(at, |census, at| {
                let ((mut from, mut thread), mut told) = (from, 0);
                while told < AT_ONCE {
                    let (&number, process) = census.all.starting_at(&from)?;
                    let first = if number == from {
                        thread
                    } else {
                        ThreadId::NONE
                    };
                    let (heard, rest) = process.ends_with_its_memory(at, memory, first);
                    told += heard.max(1);
                    (from, thread) = match rest {
                        Some(thread) if !wrong!(OnlyTheFirstFewHearAtOnce) => (number, thread),
                        _ => (number.next(), ThreadId::NONE),
                    }
                }
                Some((from, thread))
            })
        }
    }
    /// Waits until the last process has left, and says how the first one ended. It's for others: a thread in here would wait for itself. Whoever
    /// asks knows a process of it, so one has come.
    pub fn empty(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<End, Ended> {
        let end = self.census.wait(at, me, (), until)?;
        Ok(must(end, "somebody waits for a process that never came"))
    }
    /// The same for whoever knows of none, and wants no reason.
    pub(crate) fn has_nobody_left(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<(), Ended> {
        self.census.wait(at, me, (), Until::default()).map(drop)
    }
    /// This process's last thread goes. If it was the first process, the rest is over too, and nothing starts in
    /// here any more.
    pub(crate) fn ends_with(&self, at: &mut At<'_, Top>, number: ProcessId) {
        let first = self
            .census
            .with(at, |census, _| census.first == First::Is(number));
        if first && !wrong!(ContainerOutlivesItsFirst) {
            self.end(at, Kill::Asked)
        }
    }
    /// The very last act of a process, which has closed with this `end`.
    pub(crate) fn leave(&self, at: &mut At<'_, Top>, number: ProcessId, end: End) {
        let gone = self.census.with(at, |census, _| {
            if census.first == First::Is(number) {
                census.first = First::Left(end)
            }
            census.all.remove(&number)
        });
        drop(must(gone, "a process leaves a container that it isn't in"))
    }
    /// Under a mistake: its launch hasn't come that far.
    #[cfg(carrick_planted)]
    pub(crate) fn has_nobody_yet(&self, at: &mut At<'_, Top>) -> bool {
        self.census
            .with(at, |census, _| census.first == First::Comes)
    }
    /// For the idle check: does everybody in here know that it has ended?
    pub(crate) fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        let forgotten = self.census.with(&mut idle.at(), |census, at| {
            census.ended?;
            let mut next = census.all.starting_at(&ProcessId::NONE);
            while let Some((number, process)) = next {
                if process.is_open(at) {
                    return Some(*number);
                }
                next = census.all.starting_at(&number.next())
            }
            None
        });
        let Some(number) = forgotten else {
            return Ok(());
        };
        let first = number.first_thread().0;
        idle.report
            .about(format_args!("the process of thread {first}"));
        Err(Finding(
            "a container has ended, and a process in it hasn't heard of it",
        ))
    }
    /// For the idle check.
    pub(crate) fn has(&self, at: &mut At<'_, Drain>, number: ProcessId) -> bool {
        self.census
            .with(at, |census, _| census.all.get(&number).is_some())
    }
}
impl<S: Sys> Pooled for Container<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let empty = self.census.with(at, |census, _| census.is_empty());
        check(empty, "a container went, and somebody is in it")
    }
}

/// Who is in a container.
pub(crate) struct Census<S: Sys> {
    all: Map<ProcessId, Ref<Process<S>>, S>,
    first: First,
    /// Somebody has ended it. A launch looks here before it adds its first process, because the machine may have
    /// stopped by then. A fork looks here too.
    ended: Option<Kill>,
}
/// The process that the launch has made.
#[derive(Clone, Copy, PartialEq, Eq)]
enum First {
    Comes,
    Is(ProcessId),
    Left(End),
    /// Its launch has failed.
    NeverCame,
}
impl<S: Sys> Census<S> {
    /// The process of `thread` is in here from now on, and the thread will run. Whoever ends the container then
    /// finds the process here, and the thread in the process.
    pub(crate) fn add(
        &mut self,
        at: &mut At<'_, ContainerL>,
        places: Places<S>,
        thread: &Ref<Thread<S>>,
    ) {
        check(
            self.ended.is_none(),
            "a process joins a container that has ended",
        );
        let program = must(thread.program.as_ref(), "a process begins with its thread");
        let number = program.process.id();
        let is_a_child = self.first != First::Comes;
        if !is_a_child {
            self.first = First::Is(number)
        }
        let Places {
            process: place,
            thread: its_place,
            counts,
        } = places;
        let twice = self.all.insert(place, number, program.process.clone());
        check(twice.is_none(), "two processes have the same number");
        program.process.gets(at, its_place, thread, counts);
        if !(is_a_child && wrong!(ChildNeverStarts)) {
            Thread::start(thread, at)
        }
    }
    /// Somebody ends the container just now, and may not have come to this member yet. So it hears of that here.
    pub(crate) fn tell(&self, at: &mut At<'_, ContainerL>, member: &Thread<S>) {
        if let Some(why) = self.ended
            && let Some(program) = &member.program
        {
            let why = if wrong!(TellsNoReason) {
                Kill::Asked
            } else {
                why
            };
            program.process.end(at, why)
        }
    }
    /// Under a mistake: the launch has made this one.
    #[cfg(carrick_planted)]
    pub(crate) fn is_the_first(&self, member: &Thread<S>) -> bool {
        let program = member.program.as_ref();
        program.is_some_and(|program| self.first == First::Is(program.process.id()))
    }
    fn is_empty(&self) -> bool {
        self.all.starting_at(&ProcessId::NONE).is_none()
    }
}
impl<S: Sys> State for Census<S> {
    type Shared = ();
    /// That nobody is in it any more.
    type Want = ();
    /// How the first one ended, if one ever came.
    type Got = Option<End>;
    const NAME: &'static str = "the last process of a container";
    fn ready(&self, _: &(), (): &()) -> bool {
        let is_over = matches!(self.first, First::Left(_) | First::NeverCame);
        is_over && (self.is_empty() || wrong!(EmptyWithTheFirst))
    }
    fn take(&mut self, _: &(), (): &()) -> Option<End> {
        match self.first {
            First::Left(end) => Some(end),
            First::NeverCame => None,
            First::Comes | First::Is(_) => stop("`ready` said so"),
        }
    }
}
