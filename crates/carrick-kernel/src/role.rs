//! What a personality supplies. Each thread and each process carries its own object, so two kinds
//! run side by side, and there is no "which kind" to ask.
use crate::{
    AllIdle, ClockFace, ClockPage, ClockPages, Cx, Exiting, Finding, Hidden, LastOut, Secret,
    StallReport, Stream, random::Random, shown::Rests,
};
use carrick_arch::{Access, Cause, Trap, UserFault, UserVa};
use carrick_mem::{Bytes, ImageBytes, MostThreads, NoAccess, Ref, Sys, TakeError};
use carrick_sync::{Alerts, At, Top};
use carrick_wire::{
    Atomics, Cursor, End, MAX_PERSONALITIES, PersonalityName, StartError, must, wrong,
};
use core::{any::Any, num::NonZeroU64};

pub trait ThreadRole<S: Sys>: Send + Sync {
    /// The first thread of a launch is there, and will load its program next. That may take long, because [`load`](Self::load)
    /// may wait for the host, and this always comes before it. Whoever wants to reach the thread from elsewhere takes its
    /// [`process`](Cx::process) and its [`thread`](Cx::thread) here. For a copy, [`ForkReady::commit`](crate::ForkReady::commit)
    /// gives out both.
    fn begins(&self, _: &mut Cx<'_, S>) {}
    /// Puts a program into its new process, on the first thread, which then enters user mode. Only that one's role is
    /// ever asked. If nothing may run, it says why. The bytes that say what to load are gone once it is over.
    ///
    /// The vector state and the thread pointer are those after a reset when this begins, and the program begins with whatever
    /// [`Cx::extra`] makes of them here.
    fn load(&self, cx: &mut Cx<'_, S>, payload: &Bytes<S>) -> Result<(), StartError>;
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

/// What a process's **hidden thread** does. Each process has one at most, from the moment that [`Cx::hidden_one`] first asks for it. It goes on with
/// something for the program after a call has returned.
///
/// No program sees it: it has no number of a personality's, never runs the program, and isn't in [`Kernel::threads_now`](crate::Kernel::threads_now).
/// But it's a thread of its process. It has the memory, its stack and its time count there, and a kill reaches it like any other. The process ends
/// once the last thread of the *program* has gone, and this one goes then too. An `exec` ends it, and the child of a fork has none.
///
/// **Nobody ends one thread of a program alone.** Only its process ends a thread: all of them, or all but the one that wants to be alone. Each time
/// the hidden one goes too. So a call that has to go needn't ask whether the hidden thread goes on without it. Whoever changes that rule has to say
/// what then becomes of what such a call has begun here.
pub trait HiddenRole<S: Sys>: Any + Send + Sync {
    /// All that it ever does. It comes back once the thread has been killed, and not before. By then it has let go of all that it had for the
    /// program, a part at a time if that is much. The role itself goes later, with the thread's record. It tells the program nothing more: that may have ended.
    fn lives(&self, cx: &mut Hidden<'_, S>);
}

pub trait ProcessRole<S: Sys>: Send + Sync {
    /// Runs once, on the last thread out. That may be the [hidden one](HiddenRole), which no other role has ever seen. So this asks nothing about
    /// the thread that it runs on.
    ///
    /// The process still has its [place](LastOut::place) in the container. Unless this takes that, it goes as soon as this returns.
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

/// What a launch asks for, and what a kernel file says it has. A kind of personality has one name, and it stands nowhere else.
pub trait Named {
    const NAME: PersonalityName;
}
/// A personality that a kernel file can name: [`kernel!`](crate::kernel).
///
/// It only makes one of itself. [`Kinds::link`] adds that, so the kernel has just what the file names:
///
/// ```
/// # use carrick_kernel::{AllIdle, Finding, Kinds, Launch, Linked, Named, Personality, Roles};
/// # use carrick_mem::{Sys, TakeError};
/// # use carrick_sync::{At, Top};
/// # use carrick_wire::{PersonalityName, StartError};
/// # struct Mine;
/// # impl Named for Mine { const NAME: PersonalityName = PersonalityName::of(b"mine"); }
/// # impl<S: Sys> Personality<S> for Mine {
/// #     fn admit(&'static self, _: &mut At<'_, Top>, _: &Launch<S>) -> Result<Roles<S>, StartError> { todo!() }
/// #     fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> { todo!() }
/// # }
/// impl<S: Sys> Linked<S> for Mine {
///     fn make(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<Self, TakeError> {
///         Ok(Mine)
///     }
/// }
/// ```
/// It can't add another one:
/// ```compile_fail,E0596
/// # use carrick_kernel::{AllIdle, Finding, Kinds, Launch, Linked, Named, Personality, Roles};
/// # use carrick_mem::{Sys, TakeError};
/// # use carrick_sync::{At, Top};
/// # use carrick_wire::{PersonalityName, StartError};
/// # struct Mine;
/// # impl Named for Mine { const NAME: PersonalityName = PersonalityName::of(b"mine"); }
/// # impl<S: Sys> Personality<S> for Mine {
/// #     fn admit(&'static self, _: &mut At<'_, Top>, _: &Launch<S>) -> Result<Roles<S>, StartError> { todo!() }
/// #     fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> { todo!() }
/// # }
/// impl<S: Sys> Linked<S> for Mine {
///     fn make(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<Self, TakeError> {
///         kinds.add(at, Mine)?;
///         Ok(Mine)
///     }
/// }
/// ```
/// And it can't say that all went well without one:
/// ```compile_fail,E0308
/// # use carrick_kernel::{AllIdle, Finding, Kinds, Launch, Linked, Named, Personality, Roles};
/// # use carrick_mem::{Sys, TakeError};
/// # use carrick_sync::{At, Top};
/// # use carrick_wire::{PersonalityName, StartError};
/// # struct Mine;
/// # impl Named for Mine { const NAME: PersonalityName = PersonalityName::of(b"mine"); }
/// # impl<S: Sys> Personality<S> for Mine {
/// #     fn admit(&'static self, _: &mut At<'_, Top>, _: &Launch<S>) -> Result<Roles<S>, StartError> { todo!() }
/// #     fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> { todo!() }
/// # }
/// impl<S: Sys> Linked<S> for Mine {
///     fn make(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<Self, TakeError> {
///         Ok(())
///     }
/// }
/// ```
pub trait Linked<S: Sys>: Personality<S> + Named + Sized + 'static {
    /// Makes it, with whatever it needs.
    ///
    /// # Errors
    /// If there is no memory.
    fn make(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<Self, TakeError>;
}

struct Kind<S: Sys> {
    name: PersonalityName,
    personality: &'static dyn Personality<S>,
}
/// The personalities in one kernel file.
pub struct Kinds<S: Sys> {
    kinds: [Option<Kind<S>>; MAX_PERSONALITIES],
    random: &'static Random<S>,
    rests: &'static Rests<S>,
    /// Bare: so many ticks has a second.
    hz: NonZeroU64,
}
impl<S: Sys> Kinds<S> {
    /// Bare: so many ticks has a second.
    pub(crate) fn new(
        random: &'static Random<S>,
        rests: &'static Rests<S>,
        hz: NonZeroU64,
    ) -> Self {
        Kinds {
            kinds: [const { None }; MAX_PERSONALITIES],
            random,
            rests,
            hz,
        }
    }
    /// Pages in which programs read the time, for a personality whose programs do. Its processes say so:
    /// [`ProcessRole::clock_page`]. Without one, nobody ever pays for it.
    pub fn clock_pages<F: ClockFace + Atomics + 'static>(&self) -> ClockPages<S, F> {
        ClockPages::new(self.hz)
    }
    /// For a personality that needs a secret of its own from the start. As [`Kernel::random`](crate::Kernel::random), which isn't there yet.
    pub fn random(&self, at: &mut At<'_, Top>) -> Secret {
        let mut bytes = [0; 16];
        self.random.fill(at, &mut bytes);
        Secret::new(must(Cursor::new(&bytes).take(), "as long as both numbers"))
    }
    /// Where those are left who wait for something that has changed at a drain point: see [`Rests`]. A kernel has one, and a thread for it.
    pub fn rests(&self) -> &'static Rests<S> {
        self.rests
    }
    pub(crate) fn find(&self, name: PersonalityName) -> Option<&'static dyn Personality<S>> {
        let mut kinds = self.kinds.iter().flatten();
        kinds
            .find(|kind| kind.name == name)
            .map(|kind| kind.personality)
    }
    pub(crate) fn each(&self) -> impl Iterator<Item = &'static dyn Personality<S>> {
        self.kinds.iter().flatten().map(|kind| kind.personality)
    }
    /// What a kernel file does with each type that it names.
    ///
    /// # Errors
    /// If there is no memory.
    ///
    /// On a stack frame of its own, or whoever makes the kernel would have room for all of a large personality beside its own parts
    /// (STACK).
    #[inline(never)]
    pub fn link<P: Linked<S>>(&mut self, at: &mut At<'_, Top>) -> Result<(), TakeError> {
        let made = self.makes::<P>(at);
        self.keep(at, made)
    }
    /// A function of its own for the same reason as [`keep`](Self::keep). Otherwise it depends on the optimizer how often [`link`](Self::link)
    /// has room for a whole personality.
    #[inline(never)]
    fn makes<P: Linked<S>>(&self, at: &mut At<'_, Top>) -> Result<P, TakeError> {
        P::make(self, at)
    }
    /// Keeps it for ever. Whoever launches a program finds it by its [`NAME`](Named::NAME).
    pub fn add<P: Personality<S> + Named + 'static>(
        &mut self,
        at: &mut At<'_, Top>,
        p: P,
    ) -> Result<(), TakeError> {
        self.keep(at, Ok(p))
    }
    /// A function of its own, and it takes the answer as it came: Linux is large, and each time that it moves, it needs room on the stack
    /// once more.
    #[inline(never)]
    fn keep<P: Personality<S> + Named + 'static>(
        &mut self,
        at: &mut At<'_, Top>,
        made: Result<P, TakeError>,
    ) -> Result<(), TakeError> {
        let first = self.kinds.first().and_then(|kind| kind.as_ref());
        let name = match first {
            Some(first) if wrong!(TheSecondKindHasTheFirstName) => first.name,
            Some(_) | None => P::NAME,
        };
        let place = self.kinds.iter_mut().find(|place| place.is_none());
        let place = must(place, "a kernel file has too many personalities");
        if let Err(why) = made {
            return Err(why);
        }
        // Its place comes first, and then the answer goes there as it is. To take the personality out of it would need the room once more.
        let kept = S::memory().place(at)?.gets(made);
        let personality = must(kept.as_ref().ok(), "nothing has failed");
        *place = Some(Kind { name, personality });
        Ok(())
    }
}

/// What a launch asks a personality for: [`Personality::admit`].
pub struct Launch<S: Sys> {
    /// Only the personality reads it. It's gone once the program has loaded, unless a role keeps it.
    pub payload: Ref<Bytes<S>>,
    /// Standard input, output and error. `None` is an output that nobody wants. A program that writes there
    /// hears that all of it has gone.
    pub stdio: [Option<Ref<Stream<S>>>; 3],
    /// The files that the program starts with, if it comes with an image.
    pub image: Option<ImageBytes>,
    /// So many threads and processes may its container have together, as with Docker's `--pids-limit`. `None` is no limit.
    ///
    /// A process counts as one, and each thread beside its first as one more. A [hidden](HiddenRole) thread doesn't count.
    pub most_threads: Option<MostThreads>,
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
    Memory {
        va: UserVa,
        access: Access,
        why: NoAccess,
        cause: Cause,
    },
    /// It may do that there, but what is mapped has no such page: [`TouchError::PastTheEnd`](carrick_mem::TouchError).
    PastTheEnd {
        va: UserVa,
        access: Access,
        cause: Cause,
    },
    /// It may do that there, and the file is so long. But nobody has written there yet, and there is no room for one more page:
    /// [`TouchError::NoRoom`](carrick_mem::TouchError).
    NoRoom {
        va: UserVa,
        access: Access,
        cause: Cause,
    },
    Cpu(UserFault, Cause),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    Interrupt,
    Finish,
}
