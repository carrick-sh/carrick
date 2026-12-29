//! What a personality supplies. Each thread and each process carries its own object, so two kinds
//! run side by side, and there is no "which kind" to ask.
use crate::{
    AllIdle, ClockFace, ClockPage, ClockPages, Cx, Exiting, Finding, LastOut, StallReport, Stream,
    random::Random,
};
use carrick_arch::{Access, Trap, UserFault, UserVa};
use carrick_mem::{Bytes, ImageBytes, Ref, Sys, TakeError};
use carrick_sync::{Alerts, At, Top};
use carrick_wire::{
    Atomics, Cursor, End, MAX_PERSONALITIES, PersonalityName, StartError, must, wrong,
};
use core::num::NonZeroU64;

pub trait ThreadRole<S: Sys>: Send + Sync {
    /// The first thread of a launch is there, and will load its program next. That may take long, because [`load`](Self::load)
    /// may wait for the host, and this always comes before it. Whoever wants to reach the thread from elsewhere takes its
    /// [`process`](Cx::process) and its [`thread`](Cx::thread) here. For a copy, [`ForkReady::commit`](crate::ForkReady::commit)
    /// gives out both.
    fn begins(&self, _: &mut Cx<'_, S>) {}
    /// Puts the program of a launch into its process, on the first thread, which then enters user mode. Only that one's role is
    /// ever asked. If nothing may run, it says why.
    ///
    /// The vector state and the thread pointer are those after a reset when this begins, and the program begins with whatever
    /// [`Cx::extra`] makes of them here.
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError>;
    /// Every call from every thread comes here (DOOR). `imm` is the number in the instruction.
    ///
    /// Bare: the number in the CPU's instruction, which Linux never looks at.
    fn syscall(&self, cx: &mut Cx<'_, S>, imm: u16);
    /// Fix it, or arrange for the program to hear of it.
    fn trouble(&self, cx: &mut Cx<'_, S>, t: Trouble);
    /// These alerts were posted, and have been cleared. Look at your own state.
    fn attention(&self, cx: &mut Cx<'_, S>, bits: Alerts);
    /// The thread has got a CPU since its program last ran, maybe another one, and is about to go back. Whatever this does may sleep: if
    /// the thread gets a CPU again meanwhile, this is called once more.
    ///
    /// Never for a page fault or a call that has kept its CPU. The answer is whether it has done anything at all: only then may it have
    /// slept, and the kernel looks at everything again.
    fn comes_back(&self, _: &mut Cx<'_, S>, _: LeftAt) -> bool {
        false
    }
    fn ending(&self, cx: &mut Exiting<'_, S>);
    /// Alerts that may mean a fatal signal arrived while waiting for a page of an object (3.12 / slice 9).
    #[cfg(carrick_planted)]
    fn page_wait_until(&self) -> carrick_sync::Until {
        carrick_sync::Until::default()
    }
    /// Consumes a pending unblocked fatal signal and ends `process`. Returns `true` if ended.
    #[cfg(carrick_planted)]
    fn take_fatal_signal(
        &self,
        _at: &mut At<'_, carrick_sync::Drain>,
        _process: &crate::Process<S>,
    ) -> bool {
        false
    }
    /// Re-posts the signal alert if a caught signal stayed pending across a page wait.
    #[cfg(carrick_planted)]
    fn repost_signals(&self, _at: &mut At<'_, carrick_sync::Drain>, _thread: &crate::Thread<S>) {}
}

pub trait ProcessRole<S: Sys>: Send + Sync {
    /// Runs once, on the last thread out.
    ///
    /// The process's streams go here. The object may stay for a while, and as long as it has an input, that looks as if a program outside
    /// of the job read from it. So the job would be over without a word of the host about its last `Recv`.
    fn ending(&self, cx: &mut LastOut<'_, S>, end: End);
    /// A polite request, from the embedder or from a process of another kind.
    fn ask(&self, at: &mut At<'_, Top>, what: Ask);
    /// How good a victim it is when memory runs out. 0 is the last to go.
    ///
    /// Bare: a weight, only to compare with others.
    fn oom_weight(&self) -> u8;
    /// Checks the process's own laws while every CPU is idle, and shows what waits and is its alone.
    fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding>;
    fn describe(&self, out: &mut StallReport);
    /// The page in which its program reads the time, from [`Kinds::clock_pages`]. All programs of a container that have one have the same, and
    /// nothing is promised between the pages of two containers. The core asks once, when the process is made, so a copy of
    /// the process is asked too.
    ///
    /// Nobody notes a moment for a container that has no page yet. So either a container's first process has one, or no process does that hears
    /// of a time before the first page is there: a later one could show less than such a process has heard.
    fn clock_page(&self) -> Option<Ref<ClockPage<S>>> {
        None
    }
}

pub trait Personality<S: Sys>: Send + Sync {
    fn name(&self) -> PersonalityName;
    /// It lives as long as the machine, so its pools and tables do too.
    ///
    /// The launch can still fail after this, and then no thread ever comes that could call
    /// [`ProcessRole::ending`]. So whatever the roles take here, such as a number, goes back in
    /// [`Pooled::last`](carrick_mem::Pooled::last).
    fn admit(&'static self, at: &mut At<'_, Top>, what: &Launch<S>)
    -> Result<Roles<S>, StartError>;
    /// Checks whatever isn't one process's alone, while every CPU is idle. Every object that waits and may have
    /// more than one owner is shown to [`AllIdle::look`] here, once.
    fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding>;
}

/// The personalities in one kernel file.
pub struct Kinds<S: Sys> {
    kinds: [Option<&'static dyn Personality<S>>; MAX_PERSONALITIES],
    random: &'static Random<S>,
    /// Bare: so many ticks has a second.
    hz: NonZeroU64,
}
impl<S: Sys> Kinds<S> {
    /// Bare: so many ticks has a second.
    pub(crate) fn new(random: &'static Random<S>, hz: NonZeroU64) -> Self {
        Kinds {
            kinds: [None; MAX_PERSONALITIES],
            random,
            hz,
        }
    }
    /// Pages in which programs read the time, for a personality whose programs do. Its processes say so:
    /// [`ProcessRole::clock_page`]. Without one, nobody ever pays for it.
    pub fn clock_pages<F: ClockFace + Atomics + 'static>(&self) -> ClockPages<S, F> {
        ClockPages::new(self.hz)
    }
    /// For a personality that needs a secret of its own from the start. As [`Kernel::random`](crate::Kernel::random), which isn't there yet.
    ///
    /// Bare: random bits.
    pub fn random(&self, at: &mut At<'_, Top>) -> [u64; 2] {
        let mut bytes = [0; 16];
        self.random.fill(at, &mut bytes);
        must(Cursor::new(&bytes).take(), "as long as both numbers")
    }
    pub(crate) fn find(&self, name: PersonalityName) -> Option<&'static dyn Personality<S>> {
        self.each().find(|kind| kind.name() == name)
    }
    pub(crate) fn each(&self) -> impl Iterator<Item = &'static dyn Personality<S>> {
        self.kinds.iter().copied().flatten()
    }
    /// Keeps it for ever.
    pub fn add<P: Personality<S> + 'static>(
        &mut self,
        at: &mut At<'_, Top>,
        p: P,
    ) -> Result<(), TakeError> {
        let place = self.kinds.iter_mut().find(|place| place.is_none());
        let place = must(place, "a kernel file has too many personalities");
        *place = Some(S::memory().keep(at, p)?);
        Ok(())
    }
}

pub struct Launch<S: Sys> {
    pub personality: PersonalityName,
    /// Only the personality reads it. It's gone once the program has loaded, unless a role keeps it.
    pub payload: Ref<Bytes<S>>,
    /// Standard input, output and error. `None` is an output that nobody wants. A program that writes there
    /// hears that all of it has gone.
    pub stdio: [Option<Ref<Stream<S>>>; 3],
    /// The files that the program starts with, if it comes with an image.
    pub image: Option<ImageBytes>,
}
/// A new process, and its first thread.
pub struct Roles<S: Sys> {
    pub process: Ref<dyn ProcessRole<S>>,
    pub thread: Ref<dyn ThreadRole<S>>,
}

/// Where a program was when it last stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeftAt {
    /// It asked for something, or it hasn't run yet.
    ACall,
    /// Anywhere. It can't know that it stopped.
    AnyPlace,
}
impl LeftAt {
    pub(crate) fn of(trap: &Trap) -> LeftAt {
        match trap {
            Trap::Syscall { .. } => LeftAt::ACall,
            // The page may have to be fetched, and then the thread has lost its CPU in the middle of its own code.
            Trap::PageFault { .. } if wrong!(AFaultIsLikeACall) => LeftAt::ACall,
            Trap::PageFault { .. } | Trap::Fault(_) | Trap::Pending => LeftAt::AnyPlace,
        }
    }
}

/// A fault that the core couldn't resolve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// Nothing is mapped there, or the mapping doesn't allow it.
    Memory {
        va: UserVa,
        access: Access,
    },
    /// It may do that there, but what is mapped has no such page: [`TouchError::PastTheEnd`](carrick_mem::TouchError).
    PastTheEnd {
        va: UserVa,
        access: Access,
    },
    Cpu(UserFault),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    Interrupt,
    Finish,
}
