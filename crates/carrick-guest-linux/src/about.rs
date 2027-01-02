//! What a program can ask about any process in its container: its limits, and where its robust list is. It can change the limits too.
//! Beside them is what a process says about itself: what it's called, that no program gives it new rights, and all that [`Itself`] has. And
//! what it says about its memory: [`ItsMemory`].
//!
//! The family finds it by the process's number, also once that has ended, until somebody has waited for it. So it's an object of its
//! own, which outlives the process's other parts. And the loom model `families` in `carrick-kernel` compiles this very file with the
//! family's, by its path: whatever it takes from its own crate comes through the first `use`.
use super::{STACK, at_file::Running, wrong};
use carrick_arch::{UserVa, VaRange};
use carrick_kernel::shown::{Comes, Rests, Says, Shown, Watching};
use carrick_linux_abi::{
    Dumpable, Errno, Gid, ItsMemory, Itself, Limit, Limits, MoreRights, Orphans, Resource, Rlimit,
    Uid,
};
use carrick_mem::{Bytes, Pool, Pooled, Ref, Sys, TakeError};
use carrick_sync::{At, Drain, FamilyL, Law, Level, Locked, MayAllocate, ObjectL, SignalsL, Top};
use carrick_wire::stop;
use core::mem;

pub(crate) struct About<S: Sys> {
    all: Locked<All<S>, SignalsL, S>,
    /// Only here, and with a lock of their own: nearly every `open` reads one, and has no other business with the kernel's lock (#5436).
    /// So whoever changes one, for this process or for another, needs just this lock. Nothing in `all` depends on them, and whoever wants
    /// both takes this one inside the other.
    limits: Locked<Held, ObjectL, S>,
    /// For whoever has a descriptor of the process: pidfd_open(2).
    pub(crate) end: End<S>,
}
/// How far the end of a process or of a thread is, and where those wait who have a descriptor of it.
pub(crate) struct End<S: Sys> {
    its: Locked<ItsEnd<S>, ObjectL, S>,
}
struct ItsEnd<S: Sys> {
    now: Shown<Stage>,
    /// Where those wait who have a descriptor. It comes with the first one, so nobody else pays for it.
    watched: Option<Ref<Watching<Stage, S>>>,
}
impl<S: Sys> Law for ItsEnd<S> {
    /// Whoever waits does that at `watched`.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for End<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> End<S> {
    pub(crate) fn of_a_new_one() -> Self {
        End {
            its: Locked::new(ItsEnd {
                now: Shown::new(Stage::LIVES),
                watched: None,
            }),
        }
    }
    /// The family says so, in the hold in which it's true.
    ///
    /// A hold may do this for many processes, and each may have many who watch. Only the first of them looks at a few there.
    pub(crate) fn comes_to(&self, at: &mut At<'_, FamilyL>, stage: Stage) {
        let (now, watched) = self.its.with(at, |end, _| {
            let now = end.now.becomes(stage, Comes::Nothing);
            (now, end.watched.clone())
        });
        if let Some((now, watched)) = now.zip(watched) {
            Watching::shows_without_a_pause(&watched, at, now)
        }
    }
    pub(crate) fn stage<H: Level>(&self, at: &mut At<'_, H>) -> Shown<Stage> {
        self.its.with(at, |end, _| end.now)
    }
    /// For whoever gets a descriptor. All of them wait at the same place.
    pub(crate) fn watched<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        ends: &'static Ends<S>,
    ) -> Result<Ref<Watching<Stage, S>>, TakeError> {
        if let Some(watched) = self.its.with(at, |end, _| end.watched.clone()) {
            return Ok(watched);
        }
        let before = self.stage(at);
        let new = Watching::new(at, &ends.all, ends.rests, before)?;
        // If somebody else was faster, theirs is the one, and this goes after the hold.
        let (watched, now) = self.its.with(at, |end, _| {
            let watched = end.watched.get_or_insert_with(|| new.clone()).clone();
            (watched, end.now)
        });
        // It may have ended before anybody could find the place.
        if !wrong!(WhoeverComesLateSeesTheOldStage) {
            watched.shows(at, now)
        }
        if wrong!(TheSlowerOneWaitsAlone) {
            return Ok(new);
        }
        Ok(watched)
    }
}
/// Where the ends come from that somebody watches.
pub(crate) struct Ends<S: Sys> {
    pub(crate) all: Pool<Watching<Stage, S>>,
    /// Those of threads. A process has its own in its [`About`].
    pub(crate) of_threads: Pool<End<S>>,
    pub(crate) rests: &'static Rests<S>,
}
impl<S: Sys> Ends<S> {
    pub(crate) fn new(rests: &'static Rests<S>) -> Self {
        Ends {
            all: Pool::new::<S>(),
            of_threads: Pool::new::<S>(),
            rests,
        }
    }
}
/// How far a process's end is. It only goes on.
///
/// Its family changes it, each time in the hold in which that is so for everybody else too. So whoever has the family's lock and finds that the
/// process isn't gone knows that its number is still its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stage {
    /// Its parent can wait for it, or could. For a poll that is POLLIN.
    pub(crate) has_ended: bool,
    /// Somebody has waited for it, or nobody ever will. Its number may be somebody else's. For a poll that is POLLHUP.
    pub(crate) has_gone: bool,
}
impl Stage {
    pub(crate) const LIVES: Stage = Stage {
        has_ended: false,
        has_gone: false,
    };
    pub(crate) const ENDED: Stage = Stage {
        has_ended: true,
        has_gone: false,
    };
    pub(crate) const GONE: Stage = Stage {
        has_ended: true,
        has_gone: true,
    };
}
impl Says for Stage {
    const NOTHING: Self = Stage::LIVES;
    fn and(self, other: Self) -> Self {
        Stage {
            has_ended: self.has_ended && other.has_ended,
            has_gone: self.has_gone && other.has_gone,
        }
    }
    fn without(self, other: Self) -> Self {
        Stage {
            has_ended: self.has_ended && !other.has_ended,
            has_gone: self.has_gone && !other.has_gone,
        }
    }
}
/// The limits that hold for a process.
struct Held(Limits);
impl Law for Held {
    /// Each limit has a law of its own, and [`Rlimit::may_become`] is that. Nobody waits for one.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Process-wide settings shared across all threads of one process.
struct All<S: Sys> {
    memory: Whose<S>,
    /// Whether orphans from below come to this process: `PR_SET_CHILD_SUBREAPER`.
    orphans: Orphans,
}
/// Per-thread settings owned by one thread (`PR_SET_NO_NEW_PRIVS`, `PR_SET_KEEPCAPS`,
/// `PR_SET_TIMERSLACK`, `PR_MCE_KILL`). A thread's name (`PR_SET_NAME`) lives in
/// `signal::OfOne` so `/proc` and `prctl` share one owner under `SignalsL`.
pub(crate) struct OfThread<S: Sys> {
    own: Locked<ThreadOwn, ObjectL, S>,
}
struct ThreadOwn {
    /// Nothing goes by it yet: there is no file here that gives rights to whoever runs it, and no other user.
    more_rights: MoreRights,
    itself: Itself,
}
impl Law for ThreadOwn {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> OfThread<S> {
    fn new(more_rights: MoreRights, itself: Itself) -> Self {
        OfThread {
            own: Locked::new(ThreadOwn {
                more_rights,
                itself,
            }),
        }
    }
    /// For the first thread of a container.
    pub(crate) fn first() -> Self {
        let more_rights = if wrong!(NobodyEverGetsNewRights) {
            MoreRights::Never
        } else {
            MoreRights::Allowed
        };
        OfThread::new(more_rights, Itself::FIRST)
    }
    /// For the first thread of a child process.
    pub(crate) fn for_a_child(&self, at: &mut At<'_, Top>) -> Self {
        let (mut more_rights, itself) = self.own.with(at, |own, _| (own.more_rights, own.itself));
        if wrong!(AChildMayGetNewRights) {
            more_rights = MoreRights::Allowed
        }
        OfThread::new(more_rights, itself.for_a_child())
    }
    /// For a new sibling thread (`CLONE_THREAD`). Inherits the creator thread's values.
    pub(crate) fn for_a_thread(&self, at: &mut At<'_, Top>) -> Self {
        let (mut more_rights, mut itself) =
            self.own.with(at, |own, _| (own.more_rights, own.itself));
        if wrong!(AThreadMayGetNewRights) {
            more_rights = MoreRights::Allowed
        }
        itself = itself.for_a_thread();
        OfThread::new(more_rights, itself)
    }
    pub(crate) fn more_rights(&self, at: &mut At<'_, Top>) -> MoreRights {
        self.own.with(at, |own, _| own.more_rights)
    }
    pub(crate) fn sets_more_rights(&self, at: &mut At<'_, Top>, to: MoreRights) {
        self.own.with(at, |own, _| own.more_rights = to)
    }
    pub(crate) fn itself<R>(
        &self,
        at: &mut At<'_, impl Level>,
        says: impl FnOnce(&mut Itself) -> R,
    ) -> R {
        self.own.with(at, |own, _| says(&mut own.itself))
    }
    /// For the next program (`execve`). Keeps `more_rights`, and
    /// applies [`Itself::for_another_program`].
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>) {
        self.own.with(at, |own, _| {
            own.itself = own.itself.for_another_program();
            if wrong!(ANewProgramMayGetNewRights) {
                own.more_rights = MoreRights::Allowed
            }
        })
    }
}
/// What memory a child has.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Memory {
    /// A copy of its parent's.
    Copied,
    /// Its parent's own, until the child becomes another program or ends: `CLONE_VM`. Whether the parent sleeps until then is another
    /// question.
    Shared,
}
/// What has been said about a memory. The pages of prctl(2) say that of a process, but on Linux it belongs to the memory. So a child of
/// `vfork` changes its parent's too, and one of `fork` has a copy (6.12, x86-64: `vforks`, `new_code`). The processes that are in one
/// memory have this one together.
pub(crate) struct OfTheMemory<S: Sys> {
    said: Locked<Said<S>, ObjectL, S>,
}
/// Executable path stored on a process's memory for `/proc/<pid>/exe`.
pub(crate) enum ExePath<S: Sys> {
    Path(Ref<Bytes<S>>),
    /// The canonical path exceeded `PATH_MAX` (4,096 bytes); `execve` still succeeded, and
    /// reading `/proc/<pid>/exe` reports `ENAMETOOLONG`.
    TooLong,
}
impl<S: Sys> Clone for ExePath<S> {
    fn clone(&self) -> Self {
        match self {
            ExePath::Path(bytes) => ExePath::Path(bytes.clone()),
            ExePath::TooLong => ExePath::TooLong,
        }
    }
}

struct Said<S: Sys> {
    its: ItsMemory,
    /// Where a handler goes back to that brings no way of its own: `signal/way_back.rs`. Its program has a page there from its start,
    /// if its CPU is an arm64.
    way_back: Option<UserVa>,
    program: ItsProgram<S>,
}
/// What a memory knows of the program that it runs.
pub(crate) struct ItsProgram<S: Sys> {
    /// Canonical absolute path (without NUL), for `/proc/<pid>/exe`.
    pub(crate) exe: Option<ExePath<S>>,
    /// `None` if nobody can write to its file, as in an image, and for an interpreter of it.
    pub(crate) runs: Option<Ref<Running<S>>>,
}
impl<S: Sys> Default for ItsProgram<S> {
    fn default() -> Self {
        ItsProgram {
            exe: None,
            runs: None,
        }
    }
}
impl<S: Sys> Clone for ItsProgram<S> {
    fn clone(&self) -> Self {
        ItsProgram {
            exe: self.exe.clone(),
            runs: self.runs.clone(),
        }
    }
}
impl<S: Sys> Clone for Said<S> {
    fn clone(&self) -> Self {
        Said {
            its: self.its,
            way_back: self.way_back,
            program: self.program.clone(),
        }
    }
}
impl<S: Sys> Law for Said<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for OfTheMemory<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> OfTheMemory<S> {
    /// For a new program. What the old one's memory says about it comes later: [`About::begin_again`].
    pub(crate) fn new(
        at: &mut At<'_, Top>,
        all: &'static Pool<Self>,
        way_back: Option<UserVa>,
        program: ItsProgram<S>,
    ) -> Result<Ref<Self>, TakeError> {
        let its = ItsMemory::FIRST;
        let said = Said {
            its,
            way_back,
            program,
        };
        OfTheMemory::that_says(at, all, said)
    }
    fn that_says(
        at: &mut At<'_, Top>,
        all: &'static Pool<Self>,
        what: Said<S>,
    ) -> Result<Ref<Self>, TakeError> {
        let said = Locked::new(what);
        Ref::new(at, all, OfTheMemory { said })
    }
    fn says<R>(&self, at: &mut At<'_, SignalsL>, says: impl FnOnce(&mut ItsMemory) -> R) -> R {
        self.said.with(at, |said, _| says(&mut said.its))
    }
    fn way_back(&self, at: &mut At<'_, SignalsL>) -> Option<UserVa> {
        self.said.with(at, |said, _| said.way_back)
    }
    fn exe(&self, at: &mut At<'_, SignalsL>) -> Option<ExePath<S>> {
        self.said.with(at, |said, _| said.program.exe.clone())
    }
    /// What a child with a copy of this memory gets: `ItsMemory::copied()` (clearing
    /// `PR_MDWE_NO_INHERIT`, keeping `dumpable` and `huge_pages`) together with `way_back` and `exe`.
    fn for_a_child(&self, at: &mut At<'_, SignalsL>) -> Said<S> {
        self.said.with(at, |said, _| {
            if wrong!(CopyMemoryIgnoresNoInherit) {
                return said.clone();
            }
            let mut its = said.its.copied();
            if wrong!(EveryChildMayLeaveACore) {
                its.dumpable = Dumpable::Yes;
            }
            let way_back = said.way_back.filter(|_| !wrong!(AChildHasNoWayBack));
            let mut program = said.program.clone();
            if wrong!(ACopyRunsNothing) {
                program.runs = None
            }
            Said {
                its,
                way_back,
                program,
            }
        })
    }
}
/// Whose word on the memory goes for a process.
enum Whose<S: Sys> {
    /// Its memory's.
    ItsMemorys(Ref<OfTheMemory<S>>),
    /// It has ended, and has no memory any more. So this is what that said last, whatever others say of it since.
    ItsOwn(ItsMemory),
}
impl<S: Sys> Whose<S> {
    fn now(&self, at: &mut At<'_, SignalsL>) -> ItsMemory {
        match self {
            Whose::ItsMemorys(memory) => memory.says(at, |its| *its),
            Whose::ItsOwn(last) => *last,
        }
    }
    fn memory(&self) -> &Ref<OfTheMemory<S>> {
        match self {
            Whose::ItsMemorys(memory) => memory,
            Whose::ItsOwn(_) => stop("a process has ended, and its program goes on"),
        }
    }
}
impl<S: Sys> Law for All<S> {
    /// For the list Linux takes any number, [`ThreadName`] is always a good name, and what is in [`Itself`] never depends on each other.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for About<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Why a limit stays as it is.
pub(crate) enum Stays {
    Refused(Errno),
    /// Nobody would hold the new one.
    Unwritten,
}
impl<S: Sys> About<S> {
    fn new(limits: Limits, memory: Ref<OfTheMemory<S>>, orphans: Orphans) -> Self {
        let all = All {
            memory: Whose::ItsMemorys(memory),
            orphans,
        };
        About {
            all: Locked::new(all),
            limits: Locked::new(Held(limits)),
            end: End::of_a_new_one(),
        }
    }
    /// For the first process of a container.
    pub(crate) fn first(memory: Ref<OfTheMemory<S>>) -> Self {
        let limits = Limits::new(first_limit);
        About::new(limits, memory, Orphans::GoOn)
    }
    /// What is said about the memory of a child, and who waits for that one's orphans. PR_SET_DUMPABLE(2const) says nothing of a child, and on
    /// real Linux that has its parent's too. `PR_SET_CHILD_SUBREAPER` is reset unless planted.
    ///
    /// Whoever makes a child asks for this first, and in a function of its own. So while it waits for memory, nothing else that the child gets is on
    /// the stack (#6012).
    #[inline(never)]
    pub(crate) fn memory_of_a_child(
        &self,
        at: &mut At<'_, Top>,
        memory: Memory,
        all: &'static Pool<OfTheMemory<S>>,
    ) -> Result<(Ref<OfTheMemory<S>>, Orphans), TakeError> {
        let (its, for_child, parent_orphans) = self.all.with(at, |all, at| {
            let its = all.memory.memory().clone();
            let for_child = its.for_a_child(at);
            (its, for_child, all.orphans)
        });
        let is_shared = memory == Memory::Shared && !wrong!(ALentMemoryHasItsOwnWord);
        let its = if is_shared || wrong!(ACopyHasItsParentsWord) {
            its
        } else {
            OfTheMemory::that_says(at, all, for_child)?
        };
        let orphans = if wrong!(AChildGetsOrphansToo) {
            parent_orphans
        } else {
            Orphans::GoOn
        };
        Ok((its, orphans))
    }
    /// For a child whose [memory](About::memory_of_a_child) is there: getrlimit(2).
    pub(crate) fn for_a_child(
        &self,
        at: &mut At<'_, Top>,
        (its, orphans): (Ref<OfTheMemory<S>>, Orphans),
    ) -> Self {
        // All of them as they are at one moment.
        let mut limits = self.limits.with(at, |held, _| held.0);
        if wrong!(AChildHasTheFirstLimits) {
            limits = Limits::new(first_limit)
        }
        if wrong!(AChildHasOneFirstLimit) {
            limits.set(Resource::LockedMemory, first_limit(Resource::LockedMemory))
        }
        About::new(limits, its, orphans)
    }
    /// Copies the memory-tied state (`OfTheMemory`: `PR_SET_MDWE`, `way_back`, `dumpable`,
    /// `huge_pages`) for a child into `child`'s already-allocated `OfTheMemory`. Runs inside
    /// `Space::change` at [`Drain`] (cannot sleep, allocate, or fail) so the child sees the same
    /// moment as its copied memory.
    pub(crate) fn copy_memory_to(&self, at: &mut At<'_, Drain>, child: &About<S>) {
        let for_child = self
            .all
            .with(at, |all, at| all.memory.memory().for_a_child(at));
        child.all.with(at, |all, at| {
            all.memory
                .memory()
                .said
                .with(at, |dest, _| *dest = for_child)
        });
    }
    pub(crate) fn limit<H: Level>(&self, at: &mut At<'_, H>, of: Resource) -> Rlimit {
        #[cfg(carrick_planted)]
        if wrong!(ALimitIsReadWithTheKernelsLock) {
            return self
                .all
                .with(at, |_, at| self.limits.with(at, |held, _| held.0.of(of)));
        }
        self.limits.with(at, |held, _| held.0.of(of))
    }
    /// `RLIMIT_AS` and `RLIMIT_DATA` together, from one lock hold.
    pub(crate) fn memory_limits<H: Level>(&self, at: &mut At<'_, H>) -> (Rlimit, Rlimit) {
        self.limits.with(at, |held, _| {
            (held.0.of(Resource::AddressSpace), held.0.of(Resource::Data))
        })
    }
    /// How many descriptors the process may have. One that it has already stays, whatever its number is.
    pub(crate) fn open_files(&self, at: &mut At<'_, Top>) -> Rlimit {
        if wrong!(DescriptorsKeepTheFirstLimit) {
            return first_limit(Resource::OpenFiles);
        }
        let mut limit = self.limit(at, Resource::OpenFiles);
        if wrong!(NobodyOpensMoreThanAtFirst) {
            limit.soft = limit.soft.min(first_limit(Resource::OpenFiles).soft)
        }
        limit
    }
    /// How much of its memory the program may lock.
    pub(crate) fn locked_memory<H: Level>(&self, at: &mut At<'_, H>) -> Limit {
        self.limit(at, Resource::LockedMemory).soft
    }
    /// What the process says about its memory, or somebody else who has that too.
    pub(crate) fn its_memory<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        says: impl FnOnce(&mut ItsMemory) -> R,
    ) -> R {
        self.all
            .with(at, |all, at| all.memory.memory().says(at, says))
    }
    /// Where a handler of its program goes back to if it brings no way of its own.
    pub(crate) fn way_back<H: Level>(&self, at: &mut At<'_, H>) -> Option<UserVa> {
        self.all
            .with(at, |all, at| all.memory.memory().way_back(at))
    }
    /// The first program of a container is there now, in the memory that its process has had before.
    pub(crate) fn comes_back_to(&self, at: &mut At<'_, Top>, way_back: Option<UserVa>) {
        self.all.with(at, |all, at| {
            let memory = all.memory.memory();
            memory.said.with(at, |said, _| said.way_back = way_back)
        })
    }
    /// The first program of a container is there.
    pub(crate) fn runs(&self, at: &mut At<'_, Top>, program: ItsProgram<S>) {
        let old = self.all.with(at, |all, at| {
            let memory = all.memory.memory();
            memory
                .said
                .with(at, |said, _| mem::replace(&mut said.program, program))
        });
        drop(old)
    }
    /// Canonical path of the running executable, or `None` once the process has ended.
    pub(crate) fn exe<H: Level>(&self, at: &mut At<'_, H>) -> Option<ExePath<S>> {
        self.all.with(at, |all, at| match &all.memory {
            Whose::ItsMemorys(memory) => memory.exe(at),
            Whose::ItsOwn(_) => None,
        })
    }
    /// These pages are in another place now, from there on. If its handlers go back to one of them, they find it there. So does arm64's Linux
    /// *(record: `moved_way_back`)*.
    pub(crate) fn its_way_back_moves<H: Level>(
        &self,
        at: &mut At<'_, H>,
        pages: VaRange,
        to: UserVa,
    ) {
        let moves = |old: UserVa| {
            let behind = old.get().checked_sub(pages.start.get());
            let behind = behind.filter(|behind| *behind < pages.pages.bytes());
            match behind {
                Some(behind) if !wrong!(AMovedWayBackIsForgotten) => {
                    to.get().checked_add(behind).and_then(UserVa::new)
                }
                Some(_) | None => Some(old),
            }
        };
        self.all.with(at, |all, at| {
            let memory = all.memory.memory();
            memory
                .said
                .with(at, |said, _| said.way_back = said.way_back.and_then(moves))
        })
    }
    /// Whether orphans from below come to this process (`PR_SET_CHILD_SUBREAPER`).
    pub(crate) fn orphans(&self, at: &mut At<'_, impl Level>) -> Orphans {
        self.all.with(at, |all, _| all.orphans)
    }
    pub(crate) fn sets_orphans(&self, at: &mut At<'_, impl Level>, to: Orphans) -> Orphans {
        self.all
            .with(at, |all, _| mem::replace(&mut all.orphans, to))
    }
    /// Whether a signal that ends the process may leave a core file: `RLIMIT_CORE` and `PR_SET_DUMPABLE`, core(5).
    pub(crate) fn may_leave_a_core<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.all.with(at, |all, at| {
            let wants =
                all.memory.now(at).dumpable == Dumpable::Yes || wrong!(ACoreThatNobodyWants);
            wants
                && self
                    .limits
                    .with(at, |held, _| held.0.of(Resource::Core))
                    .soft
                    != Limit(0)
        })
    }
    /// The limit is this from now on. Gives back what it was before.
    ///
    /// It looks and writes in one hold. If another call came in between, a hard limit that this one has lowered could go up again.
    ///
    /// Whatever a program sets has to hold. So as long as [`nobody_holds_it`], a change isn't written.
    pub(crate) fn limits(
        &self,
        at: &mut At<'_, Top>,
        what: Resource,
        new: Rlimit,
    ) -> Result<Rlimit, Stays> {
        let looked = wrong!(ALimitIsWrittenInAHoldOfItsOwn).then(|| self.limit(at, what));
        S::before_a_limit_changes();
        let looked =
            looked.or_else(|| wrong!(ALimitIsSplitBehindTheStop).then(|| self.limit(at, what)));
        self.limits.with(at, |held, _| {
            let old = looked.unwrap_or(held.0.of(what));
            old.may_become(new).map_err(Stays::Refused)?;
            if new != old && nobody_holds_it(what, new) {
                return Err(Stays::Unwritten);
            }
            held.0.set(what, new);
            Ok(old)
        })
    }
    /// Whether another process may inspect this process (e.g. `get_robust_list`): ptrace(2), "Ptrace access mode checking". Who
    /// has CAP_SYS_PTRACE may look on Linux, and here nobody has that.
    pub(crate) fn may_look<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.all.with(at, |all, at| {
            all.memory.now(at).dumpable == Dumpable::Yes || wrong!(EverybodyMayLook)
        })
    }
    /// For the next program, which has a new `memory`. `before` was read from the old memory once before checking
    /// whether the new program may run, so a concurrent `PR_SET_MDWE` can't slip between the check and the commit. The limits
    /// and `orphans` stay (`getrlimit(2)`, `PR_SET_CHILD_SUBREAPER`).
    ///
    /// Whoever else is in the old memory keeps what that says.
    pub(crate) fn begin_again(
        &self,
        at: &mut At<'_, Top>,
        memory: Ref<OfTheMemory<S>>,
        before: ItsMemory,
    ) {
        let old = self.all.with(at, |all, at| {
            let old = if wrong!(TheRuleIsReadTwice) {
                all.memory.now(at)
            } else {
                before
            };
            let mut next = old.for_another_program();
            if wrong!(ANewProgramLeavesNoCore) {
                next.dumpable = old.dumpable
            }
            memory.says(at, |its| *its = next);
            if wrong!(AnExecveSpeaksForTheOldMemory) {
                all.memory
                    .memory()
                    .says(at, |its| its.dumpable = Dumpable::Yes);
                return None;
            }
            Some(mem::replace(&mut all.memory, Whose::ItsMemorys(memory)))
        });
        drop(old)
    }
    /// The process has ended, and leaves its memory. Nothing changes any more whether others may look at it (Linux 6.12, x86-64:
    /// `robust_list-others`, `vforks-others`).
    ///
    /// Its parent may have the memory back just before this, if it was lent, and change it at once. Then this process has that. On Linux
    /// that happens too: 2,982 times in 30,000 tries.
    pub(crate) fn has_ended<H: Level>(&self, at: &mut At<'_, H>) {
        let old = self.all.with(at, |all, at| {
            if wrong!(TheDeadFollowTheirMemory) {
                return None;
            }
            let last = all.memory.now(at);
            Some(mem::replace(&mut all.memory, Whose::ItsOwn(last)))
        });
        drop(old)
    }
}

/// The limits that a program begins with: what the programs had that made the records in `carrick-ladder/native`: `surroundings` in `tests/native.rs`.
pub fn first_limit(of: Resource) -> Rlimit {
    let both = |of| Rlimit {
        soft: Limit(of),
        hard: Limit(of),
    };
    let without = Rlimit {
        soft: Limit::INFINITY,
        hard: Limit::INFINITY,
    };
    match of {
        Resource::Stack => Rlimit {
            soft: Limit(STACK as u64),
            ..without
        },
        Resource::Core => Rlimit {
            soft: Limit(0),
            ..without
        },
        Resource::OpenFiles => Rlimit {
            soft: Limit(1024),
            hard: Limit(1 << 19),
        },
        Resource::LockedMemory => both(8 << 20),
        Resource::PendingSignals => both(1 << 16),
        Resource::MessageQueues => both(819_200),
        Resource::Nice | Resource::RealtimePriority => both(0),
        Resource::Cpu
        | Resource::FileSize
        | Resource::Data
        | Resource::Rss
        | Resource::Processes
        | Resource::AddressSpace
        | Resource::FileLocks
        | Resource::RealtimeTime => without,
    }
}
/// So many seconds, 136 years, that a process with one thread can't use up. It's [`Resource::Cpu`]'s unit.
const NEVER_USED: Limit = Limit(1 << 32);
/// Whose every process is: root. There are no users yet, and no call to become one. Whoever writes that gives each process its own,
/// and then this goes. So nothing builds that relied on it.
pub(crate) const EVERYBODY: Uid = Uid(0);
/// The same for its group.
pub(crate) const EVERYBODYS_GROUP: Gid = Gid(0);
/// All groups that its rights come from. Docker adds those that the image's `/etc/group` has root in. Nothing here goes by a group, because
/// root may do anything.
pub(crate) const EVERYBODYS_GROUPS: [Gid; 1] = [EVERYBODYS_GROUP];
/// Whether a program could go over such a limit and nobody would notice. Whoever makes something that a limit counts looks
/// here.
fn nobody_holds_it(what: Resource, new: Rlimit) -> bool {
    match what {
        // Nobody counts how much CPU time a process has had, before slice 4.
        Resource::Cpu => new.soft.0 < NEVER_USED.0 && !wrong!(ALimitOnTimeIsForgotten),
        // `memory` goes by them.
        Resource::Data | Resource::AddressSpace => false,
        // It isn't for root: getrlimit(2).
        Resource::Processes => EVERYBODY != Uid(0),
        // For the next program, as on Linux. This one has its stack already, and that stays as long as it is.
        Resource::Stack => false,
        // `descriptors` goes by it.
        Resource::OpenFiles => false,
        // Linux goes by it no more: getrlimit(2).
        Resource::Rss => false,
        // `write_file` goes by it.
        Resource::FileSize => false,
        // There is nothing yet that a program could have too much of.
        Resource::Core
        | Resource::LockedMemory
        | Resource::FileLocks
        | Resource::PendingSignals
        | Resource::MessageQueues
        | Resource::Nice
        | Resource::RealtimePriority
        | Resource::RealtimeTime => false,
    }
}
