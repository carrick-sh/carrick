//! One PID namespace: who is in it, who is whose parent, and how a parent hears of its child's end. pid_namespaces(7).
//!
//! It knows nothing of registers, of files or of a program's memory: `process.rs` has the calls. So the loom model `families`
//! in `carrick-kernel` can run this very file, by its path. Whatever this takes from its own crate comes through the first `use`,
//! and the model has something there that goes by the same name.
use super::{
    about::{About, End, Ends, ExePath, ItsProgram, Memory, OfTheMemory, Stage},
    fewer_in_the_model,
    signal::{
        self, FromAChild, ItsPlace, Message, Nth, Numbered, OfAHalt, Sender, Sent, StillCounts,
    },
    tests_beside, wrong,
};
use carrick_arch::UserVa;
use carrick_kernel::{
    CpuSet, ForkReady, Forked, Process, SiblingReady, Sole, Spent, Thread, Used, WaitingIn,
    lookout::Awaits,
    shown::{self, Rests, Shown, Watching},
};
use carrick_linux_abi::{
    AtItsParentsEnd, ChildDid, Errno, Group, Orphans, Pid, Resource, Sees, Session, Signal, Status,
    ThreadName, Tid, ToGroup, WaitOptions, Whom, Word, Worker,
};
use carrick_mem::{Map, NoMemory, OneThread, Pool, Pooled, Ref, Row, Sys, TakeError, Vacant};
use carrick_sync::{
    Alert, AlsoInRounds, At, AtomU64, Current, Drain, Ended, FamilyL, Gate, InRounds, Killed, Law,
    Level, Locked, ObjectL, Owed, Round, State, Ticks, Timed, Timer, Top, Until, Watch,
};
use carrick_wire::{InARow, check, low_half, must, stop};
use core::{
    cell::{Cell, OnceCell},
    iter, mem,
    num::NonZeroU64,
    ptr,
    sync::atomic::Ordering::Relaxed,
};

// The paths are for the models, which compile this file by its own.
#[path = "family/news.rs"]
mod news;
#[path = "family/stop.rs"]
mod stop;
#[path = "family/ties.rs"]
mod ties;
use news::{GoesOn, HaltNews};
pub(crate) use stop::{HasStood, Look};
use stop::{Heard, ToldOfAChild};
use ties::{Moves, Stood, Unties};

/// Where a kernel keeps its families.
pub(crate) struct Families<S: Sys> {
    families: Pool<Family<S>>,
    members: Pool<Member<S>>,
    signals: Pool<signal::OfProcess<S>>,
    abouts: Pool<About<S>>,
    memories: Pool<OfTheMemory<S>>,
    at_work: Pool<signal::AtWork<S>>,
    ends: Ends<S>,
}
impl<S: Sys> Families<S> {
    pub(crate) fn new(rests: &'static Rests<S>) -> Self {
        Families {
            families: Pool::new::<S>(),
            members: Pool::new::<S>(),
            signals: Pool::new::<S>(),
            abouts: Pool::new::<S>(),
            memories: Pool::new::<S>(),
            at_work: Pool::new::<S>(),
            ends: Ends::new(rests),
        }
    }
    /// A family of its own, for the first process of a container. Nobody finds that in there before it
    /// [begins](Member::begins), and if it never does, all of this just goes.
    pub(crate) fn first(&'static self, at: &mut At<'_, Top>) -> Result<Ref<Member<S>>, TakeError> {
        let place = Vacant::new(at)?;
        let mut people = Map::new();
        let first_birth = must(NonZeroU64::new(1), "1 is non-zero");
        people.insert(place, Pid::FIRST, Number::new(Some(first_birth)));
        let known = Locked::new(Known {
            people,
            last: Pid::FIRST,
            next_birth: 2,
            want_orphans: 0,
            moves: Moves::NONE,
            leaving: None,
            #[cfg(carrick_planted)]
            leak: None,
        });
        let family = Ref::new(at, &self.families, Family { known })?;
        let signals = signal::OfProcess::new(at, signal::Whose::First)?;
        let signals = Ref::new(at, &self.signals, signals)?;
        let about = self.about_the_first(at)?;
        self.member(at, family, Pid::FIRST, signals, about)
    }
    // In a function of its own, or `first` would have room for this beside the process's signals.
    #[inline(never)]
    fn about_the_first(&'static self, at: &mut At<'_, Top>) -> Result<Ref<About<S>>, TakeError> {
        let memory = OfTheMemory::new(at, &self.memories, None, ItsProgram::default())?;
        Ref::new(at, &self.abouts, About::first(memory))
    }
    // In a function of its own, or `first` would have room for this beside the process's signals.
    #[inline(never)]
    fn member(
        &'static self,
        at: &mut At<'_, Top>,
        family: Ref<Family<S>>,
        pid: Pid,
        signals: Ref<signal::OfProcess<S>>,
        about: Ref<About<S>>,
    ) -> Result<Ref<Member<S>>, TakeError> {
        // With what counts its references, or the heap gives each process 2 KiB. Where the kernel's tests run, its locks and lists are larger.
        #[cfg(target_os = "none")]
        const {
            check(
                size_of::<Member<S>>() <= 1_024 - 32,
                "a process's member needs more than 1 KiB",
            )
        }
        let member = Member {
            all: self,
            family,
            pid,
            begins: Gate::new(MayBegin(true)),
            children: Gate::new(Children::new()),
            signals,
            timer: Timer::new(),
            about,
        };
        Ref::new(at, &self.members, member)
    }
}

/// Whether taking a thread's robust list head clears it to zero or keeps it (for planted mistakes).
#[derive(Clone, Copy)]
pub(crate) enum ClearHead {
    Clear,
    Keep,
}

/// Who is known by which number. Everything that ties processes together changes under this one lock.
pub(crate) struct Family<S: Sys> {
    known: Locked<Known<S>, FamilyL, S>,
}
impl<S: Sys> Pooled for Family<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let (never_began, left, want_orphans) = (self.known).with(at, |known, _| {
            // Its launch has failed before it could begin, so nobody was there to forget its number.
            let never_began = match known.people.get(&Pid::FIRST).map(|number| &number.person) {
                Some(Person::Comes) => !wrong!(WhoNeverBeganStays),
                Some(
                    Person::Thread { .. }
                    | Person::Lives { .. }
                    | Person::Left { .. }
                    | Person::OnlyAName(_),
                ) => {
                    wrong!(ALivingFirstJustGoes)
                }
                None => false,
            };
            let never_began = never_began.then(|| known.people.remove(&Pid::FIRST));
            let left = known.people.starting_at(&Pid::FIRST).is_some();
            let left = left && !wrong!(AnyNumberJustGoes);
            (never_began, left, known.want_orphans)
        });
        drop(never_began);
        check(
            !left,
            "a number is still taken, and the whole family has gone",
        );
        check(
            want_orphans == 0,
            "somebody still counts who wants orphans, and the whole family has gone",
        )
    }
}
struct Known<S: Sys> {
    people: Map<Pid, Number<S>, S, Row<Pid>>,
    /// The number that was given out last.
    last: Pid,
    /// Monotonic birth sequence number for new processes in this family, never reused.
    ///
    /// Bare: monotonic sequence counter starting at 1.
    next_birth: u64,
    /// So many want orphans, not counting the first process, which gets them in any case. This changes in the hold in which one of
    /// them says so or leaves.
    ///
    /// Bare: a count of processes.
    want_orphans: u32,
    /// How often a group may have got a tie to its session.
    moves: Moves,
    /// Whoever is just leaving children behind.
    leaving: Option<Leaving<S>>,
    /// Planted mistake `AProcessKeepsItsProc`: holds a self-reference to break ring teardown.
    #[cfg(carrick_planted)]
    leak: Option<Ref<Family<S>>>,
}
impl<S: Sys> Law for Known<S> {
    /// Nobody waits for it: a parent waits for its own [`Children`].
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What has a number that is taken: a process, or one of its other threads, and a group and a session that a process has made. They can
/// outlive it, and then nobody else may be called so (#4694, fact 9). credentials(7) has all of them.
struct Number<S: Sys> {
    person: Person<S>,
    /// Monotonic birth number belonging to this process number (outlives `execve`, cleared on reap).
    ///
    /// Bare: process birth number.
    birth: Option<NonZeroU64>,
    /// So many are in the group with this number, those that have ended too. Without any there is no such group.
    ///
    /// Bare: a count of processes.
    in_group: u32,
    /// The same for the session.
    ///
    /// Bare: a count of processes.
    in_session: u32,
    /// So many of the group may have to stand: [`Stood::Perhaps`].
    ///
    /// Bare: a count of processes.
    stood: u32,
}
impl<S: Sys> Number<S> {
    /// Bare: process birth number.
    fn new(birth: Option<NonZeroU64>) -> Self {
        Number {
            person: Person::Comes,
            birth,
            in_group: 0,
            in_session: 0,
            stood: 0,
        }
    }
}
/// Where somebody belongs. A child has both from its parent.
///
/// All of a group is in one session, because whoever makes a session of its own leaves its group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Belongs {
    pub(crate) group: Group,
    pub(crate) session: Session,
}
impl Belongs {
    /// A session of its own, and a group of its own in it.
    fn to_itself(process: Pid) -> Belongs {
        Belongs {
            group: Group::made_by(process),
            session: Session::made_by(process),
        }
    }
}
enum Person<S: Sys> {
    /// The number is taken, and its fork or its launch isn't that far yet.
    Comes,
    Lives {
        member: Ref<Member<S>>,
        /// `None` for the first process, and for whoever outlives that.
        parent: Option<Pid>,
        belongs: Belongs,
        /// The kernel process, to end it on a deadly signal. `None` for the first process until it has a thread.
        process: Option<Ref<Process<S>>>,
        /// Which of its threads has the process's own number.
        main: Nth,
        /// The first thread's robust list head (set_robust_list(2)).
        robust_list: Word,
        /// Its [group's number](Number::stood) counts it too.
        stood: Stood,
        /// Its place in the container. The kernel's process has that until its last thread is out, and then it waits here until the process leaves.
        place: Option<OneThread<S>>,
    },
    /// It has ended, and nobody has waited for it. Its parent can still move it to another group, and everybody can still ask
    /// [about](About) it.
    Left {
        /// `None` for the first process, and for whoever outlives that. Updated on reparenting.
        parent: Option<Pid>,
        belongs: Belongs,
        about: Ref<About<S>>,
        /// Leader's name at exit, for `/proc/<pid>/stat` and `/proc/<pid>/status`.
        name: ThreadName,
        /// Leader's five signal masks at exit, for `/proc/<pid>/status`.
        masks: signal::SignalMasks,
        /// How long it has worked, for whoever asks for its clock.
        worked: Used,
        /// Its first thread could run there: sched_getaffinity(2).
        ran_on: Option<CpuSet>,
        /// It still counts for the container's limit on threads and processes *(record: `task_limit`)*.
        _place: Option<OneThread<S>>,
        #[cfg(carrick_planted)]
        robust_list: Word,
    },
    /// A thread of this process that isn't its first. It has a number like anybody else, and its own robust list head.
    Thread {
        of: Pid,
        nth: Nth,
        robust_list: Word,
        /// Once somebody has a descriptor of it: pidfd_open(2).
        end: Option<Ref<End<S>>>,
    },
    /// Nobody is called so any more, but a group or a session still is. If it's a group, that is in this session: whoever has made
    /// it couldn't leave for another one while there was somebody in it.
    OnlyAName(Session),
}
impl<S: Sys> Person<S> {
    fn belongs(&self) -> Option<Belongs> {
        match self {
            Person::Lives { belongs, .. } | Person::Left { belongs, .. } => Some(*belongs),
            Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => None,
        }
    }
    fn about(&self) -> Option<&Ref<About<S>>> {
        match self {
            Person::Lives { member, .. } => Some(&member.about),
            Person::Left { .. } if wrong!(TheDeadHaveNoLimits) => None,
            Person::Left { about, .. } => Some(about),
            Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => None,
        }
    }
}
/// Whom a call means by its [`Whom`].
#[derive(Clone, Copy, Debug)]
enum Means {
    One(Pid),
    /// The one that was born with this, and nobody who has its number later.
    ThisOne(Pid, Birth),
    Group(Group),
    All,
}
impl Means {
    /// `own` is the caller's group. It counts when the call begins: whoever moves to another one while it waits still waits for
    /// children in the first (Linux 6.12, x86-64).
    fn new(whom: Whom, own: impl FnOnce() -> Group) -> Means {
        match whom {
            Whom::One(one) => Means::One(one),
            Whom::Group(_) if wrong!(AnyGroupIsOurs) => Means::All,
            Whom::Group(group) => Means::Group(group),
            Whom::OwnGroup if wrong!(EverybodyIsInTheFirstGroup) => {
                Means::Group(Group::made_by(Pid::FIRST))
            }
            Whom::OwnGroup => Means::Group(own()),
            Whom::Everybody => Means::All,
        }
    }
    fn of(whom: OfWhom, own: impl FnOnce() -> Group) -> Means {
        match whom {
            OfWhom::These(whom) => Means::new(whom, own),
            OfWhom::ThisOne(pid, birth) => Means::ThisOne(pid, birth),
        }
    }
}
/// Whom a wait or a signal means: as wait4(2) and kill(2) name them, or as a pidfd does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OfWhom {
    These(Whom),
    /// Whoever has the descriptor knows both. A number alone may be another child's by now.
    ThisOne(Pid, Birth),
}
impl From<Whom> for OfWhom {
    fn from(whom: Whom) -> Self {
        OfWhom::These(whom)
    }
}
impl Means {
    fn has(self, pid: Pid, group: Group, birth: Birth) -> bool {
        match self {
            Means::One(one) => one == pid,
            Means::ThisOne(one, its) => one == pid && (its == birth || wrong!(APidfdIsANumber)),
            Means::Group(its) => its == group || wrong!(AnyEndWillDo),
            Means::All => true,
        }
    }
}
/// What a descriptor stands for: pidfd_open(2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IsOf {
    Process,
    /// `PIDFD_THREAD`
    Thread,
}
/// Somebody whom a descriptor stands for, also once nobody is called so any more, or somebody else is.
pub(crate) struct Opened<S: Sys> {
    /// For a thread its own number, which no process has. That of a process's first thread is the process's.
    pub(crate) number: Pid,
    pub(crate) birth: Birth,
    pub(crate) is: IsOf,
    end: ItsEnd<S>,
    watched: Ref<Watching<Stage, S>>,
}
enum ItsEnd<S: Sys> {
    /// Also of its first thread. That one's end is its process's, whoever goes on without it *(record: `pidfd_execs`)*.
    Process(Ref<About<S>>),
    Thread(Ref<End<S>>),
}
impl<S: Sys> ItsEnd<S> {
    fn end(&self) -> &End<S> {
        match self {
            ItsEnd::Process(about) => &about.end,
            ItsEnd::Thread(end) => end,
        }
    }
}
impl<S: Sys> Opened<S> {
    pub(crate) fn stage<H: Level>(&self, at: &mut At<'_, H>) -> Stage {
        self.end.end().stage(at).is()
    }
    /// One of several that somebody waits for. Whoever has just looked and has found nothing of `counts` can sleep there: an end only goes on, so
    /// what stands there is never further than what they have read.
    pub(crate) fn watch<'a>(
        &'a self,
        me: &Current<'a, S>,
        counts: Stage,
    ) -> Watch<'a, Shown<Stage>, ObjectL, S> {
        let until = Awaits::Something;
        self.watched.watch(me, shown::Wants { counts, until })
    }
    /// An object waits here until it has ended.
    #[cfg(test)]
    fn has_a_watcher<O: carrick_sync::Observer<Shown<Stage>>>(
        &self,
        at: &mut At<'_, Top>,
        of: &O::Ref,
        node: fn(&O) -> &carrick_sync::Node<Shown<Stage>, ObjectL, S>,
    ) {
        let (counts, until) = (Stage::ENDED, Awaits::Something);
        let wants = shown::Wants { counts, until };
        self.watched.enrol(at, of, node, wants)
    }
}
/// Why nobody gets a descriptor of whoever has a number.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotOpened {
    Nobody,
    /// It's a thread's, and not its process's.
    IsAThread,
    NotNow(TakeError),
}
impl From<TakeError> for NotOpened {
    fn from(why: TakeError) -> Self {
        NotOpened::NotNow(why)
    }
}
/// Why somebody stays where it belongs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stays {
    /// It's neither the caller nor a child of its: ESRCH.
    NotMine,
    /// It's a child that runs another program by now: EACCES.
    IsAnother,
    /// EPERM
    NotAllowed,
    /// It's a thread, and not its process's first: EINVAL.
    IsAThread,
}
/// Which process and which thread a number names, in the hold of the family's lock that has found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Who {
    pub(crate) process: Pid,
    pub(crate) thread: Tid,
    /// Where that thread's signals are. `None` if its process has ended.
    pub(crate) nth: Option<Nth>,
}
impl Who {
    /// Whether this is its process's first thread, which has the process's own number.
    fn is_first(self) -> bool {
        self.numbered() == Numbered::AsItsProcess
    }
    fn numbered(self) -> Numbered {
        if self.thread == Tid::first_of(self.process) {
            Numbered::AsItsProcess
        } else {
            Numbered::ByItself
        }
    }
}
/// What a program wants to know of a clock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Asks {
    WhatItShows,
    HowFineItIs,
}
/// Somebody who has a clock that goes on while it works.
pub(crate) enum Works<S: Sys> {
    Process(Ref<Process<S>>),
    Thread(Ref<Thread<S>>),
    /// That process has ended, and this is what its clock shows until somebody has waited for it.
    Over(Used),
}
/// What [`Member::finds`] brings back: the process's [`About`], and whether the number named this process or another one, decided in
/// the same hold of the family's lock.
pub(crate) enum FoundAbout<S: Sys> {
    Mine(Ref<About<S>>),
    Another(Ref<About<S>>),
}
impl<S: Sys> FoundAbout<S> {
    pub(crate) fn about(self) -> Ref<About<S>> {
        match self {
            FoundAbout::Mine(about) | FoundAbout::Another(about) => about,
        }
    }
}
/// One of those whom a call means, in the hold of the family's lock that has found it.
pub(crate) enum Found<'a, S: Sys> {
    /// It can't leave in this hold.
    Lives {
        member: &'a Ref<Member<S>>,
        /// To end it on a deadly signal. See [`Person::Lives`].
        process: Option<&'a Ref<Process<S>>>,
    },
    /// It has ended, and nobody has waited for it. `kill` finds it all the same, and a signal does nothing to it: kill(2).
    Over,
}
/// So many children change their parent in one hold, and somebody goes so many processes up, because every other CPU may be waiting for the
/// lock. [`Member::means`] is the exception.
const AT_ONCE: usize = fewer_in_the_model!(16);
const HIGHEST: u32 = Pid::HIGHEST.get();
/// The one that comes after it, as on real Linux (#4694). So the numbers below are given out only once.
const AND_THEN: u32 = 300;
const IS_A_NUMBER: &str = "a number is from 1 to the highest";

impl<S: Sys> Known<S> {
    /// Of a process that is here.
    pub(crate) fn birth_of(&self, pid: Pid) -> Birth {
        let birth = self.people.get(&pid).and_then(|number| number.birth);
        Birth::new(must(birth, "a process was born"))
    }
    /// Whether whoever was born with this still has the number.
    fn is_still(&self, one: Pid, birth: Birth) -> bool {
        let its = self.people.get(&one).and_then(|number| number.birth);
        its.map(Birth::new) == Some(birth) || wrong!(APidfdReachesWhoeverHasTheNumber)
    }
    /// Allocates the next monotonic birth number.
    ///
    /// Bare: process/thread birth number.
    fn alloc_birth(&mut self) -> NonZeroU64 {
        let n = self.next_birth;
        self.next_birth = self.next_birth.saturating_add(1).max(1);
        must(NonZeroU64::new(n), "birth counter is non-zero")
    }
    /// The next one that nobody has, and no group and no session either. `None` if all are taken.
    ///
    /// It's one way down the map, or two after the highest number, however many are taken. Every CPU may be waiting meanwhile.
    fn takes_a_number(&mut self, place: Vacant<Pid, Number<S>, S, Row<Pid>>) -> Option<Pid> {
        let free_from = |number: Pid| {
            let free = if wrong!(TwoHaveOneNumber) {
                Some(number)
            } else {
                self.people.lowest_free(number)
            };
            free.filter(|free| free.get() <= HIGHEST)
        };
        let and_then = must(Pid::new(AND_THEN), IS_A_NUMBER);
        let next = self.last.after().and_then(free_from);
        let next = next.or_else(|| free_from(and_then))?;
        let birth = self.alloc_birth();
        self.people.insert(place, next, Number::new(Some(birth)));
        self.last = next;
        Some(next)
    }
    /// It belongs wherever its parent does at this moment, and this says where. The first process begins a session.
    fn begins(
        &mut self,
        member: Ref<Member<S>>,
        parent: Option<Pid>,
        process: Option<Ref<Process<S>>>,
    ) -> Belongs {
        let pid = member.pid;
        let belongs = match parent {
            Some(parent) => must(self.belongs(parent), "a parent isn't there"),
            None => Belongs::to_itself(pid),
        };
        let robust_list = if wrong!(AChildHasItsParentsRobustList) {
            parent
                .and_then(|parent| match self.people.get(&parent)?.person {
                    Person::Lives { robust_list, .. } => Some(robust_list),
                    Person::Comes
                    | Person::Left { .. }
                    | Person::Thread { .. }
                    | Person::OnlyAName(_) => None,
                })
                .unwrap_or(Word::ZERO)
        } else {
            Word::ZERO
        };
        let number = self.people.get_mut(&pid);
        let number = must(number, "a process begins, and nobody has kept its number");
        check(
            matches!(number.person, Person::Comes),
            "two processes begin with one number",
        );
        number.person = Person::Lives {
            member,
            parent,
            belongs,
            process,
            main: Nth::FIRST,
            robust_list,
            stood: Stood::No,
            place: None,
        };
        self.one_more(belongs);
        belongs
    }
    /// Which process and which thread this number names, dead or alive. `None` if no thread has this number. Every call that takes the
    /// number of a process or of a thread asks here (credentials(7)), but for those that want a process and nothing else.
    fn find(&self, number: Tid) -> Option<Who> {
        let pid = Pid::new(number.get())?;
        let (process, nth) = match &self.people.get(&pid)?.person {
            Person::Thread { .. } if wrong!(NobodyHasASecondThread) => return None,
            Person::Thread { of, nth, .. } => (*of, Some(*nth)),
            Person::Lives { main, .. } => (pid, Some(*main)),
            Person::Left { .. } => (pid, None),
            Person::Comes | Person::OnlyAName(_) => return None,
        };
        Some(Who {
            process,
            thread: number,
            nth,
        })
    }
    /// Whether this thread of `of` leaves with this number, so that it's free then. The number of its process stays with that, whichever thread has it.
    /// Nobody gives back what is somebody else's by now. Some tests have threads without any number.
    fn leaves_with(&self, number: Pid, of: Pid, nth: Nth) -> bool {
        if wrong!(TheProcessesNumberGoesToo) {
            return true;
        }
        let person = self.people.get(&number).map(|number| &number.person);
        let Some(person) = person.filter(|_| number != of) else {
            return false;
        };
        let is_its_own = matches!(person, Person::Thread { of: its, nth: its_nth, .. } if (*its, *its_nth) == (of, nth));
        check(
            is_its_own,
            "a thread leaves, and its number is somebody else's",
        );
        true
    }
    /// Moves the robust list head from a thread entry (`from`) to the process's own entry (`to`)
    /// when that thread takes over the process's number during `execve` (slice 4, 4.9).
    fn moves_robust_list(&mut self, from: Pid, to: Pid) {
        let Some(Person::Thread { robust_list, .. }) =
            self.people.get_mut(&from).map(|number| &mut number.person)
        else {
            return;
        };
        let moved = mem::replace(robust_list, Word::ZERO);
        if let Some(Person::Lives { robust_list, .. }) =
            self.people.get_mut(&to).map(|number| &mut number.person)
        {
            *robust_list = moved;
        }
    }
    /// One process as a signal call sees it, in the hold of the family's lock.
    fn found_one(&self, process: Pid) -> Option<Found<'_, S>> {
        match &self.people.get(&process)?.person {
            Person::Lives {
                member, process, ..
            } => Some(Found::Lives {
                member,
                process: process.as_ref(),
            }),
            Person::Left { .. } if !wrong!(WhoeverIsOverIsNobody) => Some(Found::Over),
            Person::Left { .. } | Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => {
                None
            }
        }
    }
    fn living(&self, who: Pid) -> Option<&Ref<Member<S>>> {
        match &self.people.get(&who)?.person {
            Person::Lives { member, .. } => Some(member),
            Person::Comes | Person::Thread { .. } | Person::Left { .. } | Person::OnlyAName(_) => {
                None
            }
        }
    }
    /// The kernel process, if it lives.
    fn process(&self, who: Pid) -> Option<&Ref<Process<S>>> {
        match &self.people.get(&who)?.person {
            Person::Lives { process, .. } => process.as_ref(),
            Person::Comes | Person::Thread { .. } | Person::Left { .. } | Person::OnlyAName(_) => {
                None
            }
        }
    }
    /// Also if it has ended, until somebody has waited for it.
    fn belongs(&self, who: Pid) -> Option<Belongs> {
        self.people.get(&who)?.person.belongs()
    }
    /// `None` if nobody is in this group.
    fn session_of(&self, group: Group) -> Option<Session> {
        let number = self.people.get(&group.maker())?;
        let session = match &number.person {
            Person::OnlyAName(session) => Some(*session),
            Person::Comes | Person::Thread { .. } | Person::Lives { .. } | Person::Left { .. } => {
                number.person.belongs().map(|its| its.session)
            }
        };
        session.filter(|_| number.in_group > 0)
    }
    fn one_more(&mut self, Belongs { group, session }: Belongs) {
        const KEPT: &str = "a group or a session has lost its number";
        const TOO_MANY: &str = "there aren't that many processes";
        let named = must(self.people.get_mut(&group.maker()), KEPT);
        named.in_group = must(named.in_group.checked_add(1), TOO_MANY);
        let named = must(self.people.get_mut(&session.maker()), KEPT);
        named.in_session = must(named.in_session.checked_add(1), TOO_MANY)
    }
    fn one_less(&mut self, Belongs { group, session }: Belongs) {
        const KEPT: &str = "somebody leaves a group or a session that nobody is in";
        let named = must(self.people.get_mut(&group.maker()), KEPT);
        named.in_group = must(named.in_group.checked_sub(1), KEPT);
        let named = must(self.people.get_mut(&session.maker()), KEPT);
        named.in_session = must(named.in_session.checked_sub(1), KEPT);
        self.frees(group.maker());
        self.frees(session.maker())
    }
    /// The number is free again, if nothing is called so any more.
    fn frees(&mut self, number: Pid) {
        let nothing = |it: &Number<S>| {
            matches!(it.person, Person::OnlyAName(_))
                && (it.in_group == 0 || wrong!(AGroupLosesItsNumber))
                && (it.in_session == 0 || wrong!(ASessionLosesItsNumber))
        };
        if self.people.get(&number).is_some_and(nothing) {
            drop(self.people.remove(&number))
        }
    }
    /// Somebody has waited for it, or nobody ever will, or it never came. Drop what comes back once the lock is open.
    #[must_use]
    fn forgets(&mut self, at: &mut At<'_, FamilyL>, pid: Pid) -> Option<Person<S>> {
        let number = must(
            self.people.get_mut(&pid),
            "nobody is called so, and somebody is forgotten",
        );
        let Some(belongs) = number.person.belongs() else {
            let is_a_number = matches!(number.person, Person::Comes | Person::Thread { .. });
            check(is_a_number, "somebody is forgotten twice");
            let gone = self.people.remove(&pid).map(|number| number.person);
            if let Some(Person::Thread { end: Some(end), .. }) = &gone
                && !wrong!(NobodySeesThatAThreadHasGone)
            {
                end.comes_to(at, Stage::GONE)
            }
            return gone;
        };
        number.birth = None;
        let gone = mem::replace(&mut number.person, Person::OnlyAName(belongs.session));
        if let Some(about) = gone.about().filter(|_| !wrong!(NobodySeesThatItHasGone)) {
            about.end.comes_to(at, Stage::GONE)
        }
        self.one_less(belongs);
        self.frees(pid);
        Some(gone)
    }
    /// This child never came: there was no memory for it, or its parent was killed or got a signal in the middle of the fork. The next
    /// one gets its number, if nobody has got a later one since.
    /// Linux takes the number last of all, so there a fork without memory leaves no gap. A program can tell by the next child.
    #[must_use]
    fn never_came(&mut self, at: &mut At<'_, FamilyL>, pid: Pid) -> Option<Person<S>> {
        let before = pid.get().checked_sub(1).and_then(Pid::new);
        if let Some(before) = before.filter(|_| self.last == pid)
            && !wrong!(AFailedForkUsesUpItsNumber)
        {
            self.last = before
        }
        self.forgets(at, pid)
    }
    /// Whether `mover` may move `who` to this group, or to one of its own if there is none, and where that one belongs then. If they are two,
    /// `child` is what the mover's children say of it: see [`Member::moves`].
    fn may_move(
        &self,
        mover: Pid,
        who: Pid,
        child: Option<Child>,
        group: Option<Group>,
    ) -> Result<Belongs, Stays> {
        let mine = must(self.belongs(mover), ASKS);
        let its = must(self.belongs(who), "a child that nobody knows");
        let one_session = its.session == mine.session || wrong!(AChildIsFetchedFromItsSession);
        let leads = its.session.maker() == who && !wrong!(ALeaderLeavesItsGroup);
        let group = group.unwrap_or(Group::made_by(who));
        let there = self.session_of(group);
        let is_there = group.maker() == who
            || there == Some(mine.session)
            || there.is_some() && wrong!(AGroupOfAnySessionWillDo);
        let is_another =
            child.is_some_and(|child| child.is_another) && !wrong!(AnotherProgramIsMoved);
        if is_another && wrong!(TheProgramBeforeItsSession) {
            return Err(Stays::IsAnother);
        }
        if !one_session || !is_there && wrong!(TheGroupBeforeTheProgram) {
            return Err(Stays::NotAllowed);
        }
        if is_another {
            return Err(Stays::IsAnother);
        }
        if leads || !is_there {
            return Err(Stays::NotAllowed);
        }
        Ok(Belongs { group, ..its })
    }
    /// Its parent waits by groups, and a wait knows only what is in its own gate. So that one hears of it in this same hold.
    fn moves(&mut self, at: &mut At<'_, FamilyL>, who: Pid, parent: Option<Pid>, to: Belongs) {
        self.is_in_another_group(who, to);
        if let Some(parent) = parent.and_then(|parent| self.living(parent))
            && !wrong!(AParentKnowsTheOldGroup)
        {
            let moves = |all: &mut Children<S>| all.moves(who, to.group);
            (parent.children).pulse(at, moves, Children::all_is_told)
        }
    }
    /// The first half of that: what the family knows.
    fn is_in_another_group(&mut self, who: Pid, to: Belongs) {
        let person = self.people.get_mut(&who).map(|number| &mut number.person);
        let before = match person {
            Some(Person::Lives { belongs, .. } | Person::Left { belongs, .. }) => {
                mem::replace(belongs, to)
            }
            Some(Person::Comes | Person::Thread { .. } | Person::OnlyAName(_)) | None => {
                stop("somebody moves who isn't there")
            }
        };
        let stood = self.stood(who);
        if !wrong!(AMoveForgetsWhoStands) {
            self.counts_in(before.group, stood, Stood::No)
        }
        // In this order, or a group could be gone in between that it stays in.
        self.one_more(to);
        self.one_less(before);
        if !wrong!(AMoveForgetsWhoStands) {
            self.counts_in(to.group, Stood::No, stood)
        }
        self.moves.one_more()
    }
    /// All whose numbers are from `first` to `last`, by their numbers.
    fn between(&self, first: Pid, last: Pid) -> impl Iterator<Item = (Pid, &Person<S>)> {
        let mut next = Some(first);
        iter::from_fn(move || {
            let (&pid, number) = self.people.starting_at(&next?)?;
            next = Pid::new(pid.get().saturating_add(1));
            (pid <= last).then_some((pid, &number.person))
        })
    }
    /// In whose row it stands: its parent's, or already another one's, if its parent is just [`Leaving`] it to that one.
    fn stands_with(&self, who: Pid) -> Option<&Ref<Member<S>>> {
        match &self.people.get(&who)?.person {
            Person::Lives { parent, .. } => parent.and_then(|parent| self.living(parent)),
            Person::Comes | Person::Thread { .. } | Person::Left { .. } | Person::OnlyAName(_) => {
                None
            }
        }
    }
    /// Turns a living `person` into `Person::Left` and returns what the caller needs to notify.
    #[inline(never)]
    fn take_living(
        person: &mut Person<S>,
        at: &mut At<'_, FamilyL>,
        how: Status,
    ) -> (Person<S>, Option<Pid>, Orphans, Option<Sender>, Over) {
        let (
            parent,
            belongs,
            about,
            (the_rest, over, worked),
            ran_on,
            (name, masks),
            (_kept_list, place),
        ) = match person {
            Person::Lives {
                parent,
                belongs,
                member,
                main,
                robust_list,
                place,
                ..
            } => {
                // Whoever is still here has ended, and nobody will wait for it: see `leaves_the_rest`.
                let the_rest = (member.children).with(at, |all, _| {
                    let over = all.at_its_own_end(how);
                    let worked = if wrong!(AClockHasTheChildrenToo) {
                        over.spent.usage.time
                    } else {
                        all.its.usage.time
                    };
                    (all.news_of_the_first(), over, worked)
                });
                (
                    *parent,
                    *belongs,
                    member.about.clone(),
                    the_rest,
                    member.signals.the_first_ran_on(at),
                    member.signals.first_status(at, *main),
                    (*robust_list, place.take()),
                )
            }
            Person::Comes | Person::Thread { .. } | Person::Left { .. } | Person::OnlyAName(_) => {
                stop("a process leaves that isn't there")
            }
        };
        if !wrong!(NobodySeesAnEnd) {
            about.end.comes_to(at, Stage::ENDED)
        }
        let wish = about.orphans(at);
        let left = Person::Left {
            parent,
            belongs,
            about,
            name,
            masks,
            worked,
            ran_on,
            _place: place,
            #[cfg(carrick_planted)]
            robust_list: if wrong!(TheDeadKeepTheirList) {
                _kept_list
            } else {
                Word::ZERO
            },
        };
        let gone = mem::replace(person, left);
        (gone, parent, wish, the_rest, over)
    }
    /// It has ended, and its parent hears of that in this same hold. If its `heir` has got its children, that one finds them from now
    /// on. Drop what comes back once the lock is open.
    #[must_use]
    fn loses(
        &mut self,
        at: &mut At<'_, FamilyL>,
        pid: Pid,
        how: Status,
        heir: Option<Pid>,
        (budget, unfinished): (&mut signal::Budget<S>, &mut Unfinished<S>),
    ) -> Person<S> {
        self.stands_perhaps(pid, Stood::No);
        let person = &mut must(self.people.get_mut(&pid), "nobody knows who leaves").person;
        let (gone, parent, wish, the_rest, over) = Self::take_living(person, at, how);
        if !wrong!(WhoHasLeftStillWants) {
            self.hears_a_wish(pid, wish, Orphans::GoOn)
        }
        let parent = parent.and_then(|parent| self.living(parent));
        let is_the_heir = |member: &Member<S>| Some(member.pid) == heir;
        let heir = heir.and_then(|heir| self.living(heir));
        let its = |all: &mut Children<S>, _: &mut At<'_, _>| {
            all.coming.is_some_and(|orphans| orphans.from == pid)
        };
        // Its new parent hears of a child too that ended before (#4694, fact 13), and not before it can wait for it. With `SA_NOCLDWAIT`
        // it hears of those for whom it can't wait. That has to be now: a wait may say after this hold that nobody is left, and then
        // SIGCHLD never comes again *(record: `after_echild`)*.
        let its_dead = |heir: &Member<S>, at: &mut At<'_, FamilyL>| {
            let dead = |all: &mut Children<S>, _: &mut At<'_, _>| {
                all.news_of(all.dead_one_of(all.coming?, None)?)
            };
            let dead = heir.children.with(at, dead);
            let dead = dead.filter(|_| !wrong!(NobodyHearsOfADeadOrphan));
            dead.or(the_rest.filter(|_| !wrong!(TheRestAreNeverHeard)))
        };
        let has_heirs = heir.is_some_and(|heir| the_rest.is_some() || heir.children.with(at, its));
        #[cfg(carrick_planted)]
        if has_heirs && wrong!(WhoeverLeavesAnOrphanStays)
            || matches!(how, Status::Signalled(_)) && wrong!(WhoeverIsKilledStays)
        {
            planted::stays(&gone)
        }
        if has_heirs
            && !parent.is_some_and(|parent| is_the_heir(parent))
            && let Some(heir) = heir
        {
            let about = its_dead(heir, at);
            self.tell_heir(at, heir, about, budget, unfinished);
        }
        let stays = parent.is_some_and(|parent| {
            let orphans = if has_heirs && is_the_heir(parent) {
                TheOrphans::AreItsOwnNow(its_dead(parent, at))
            } else {
                TheOrphans::GoToOthers
            };
            let does = (&mut *budget, &mut unfinished.child_or_parent);
            self.tells_its_parent(at, (pid, &over), (parent, orphans), does)
        });
        if !stays {
            drop(self.forgets(at, pid))
        }
        gone
    }
    /// Whether it stays for its parent to wait for, and what is left to do of the signal.
    fn tells_its_parent(
        &self,
        at: &mut At<'_, FamilyL>,
        (pid, over): (Pid, &Over),
        (parent, orphans): (&Ref<Member<S>>, TheOrphans),
        (budget, heard): (&mut signal::Budget<S>, &mut Heard<S>),
    ) -> bool {
        // Only an orphan's changes, and this one's parent lives.
        let own = parent.children.with(at, |all, _| all.at_its_end(pid));
        let own = own.or_else(|| wrong!(NoSignalIsSigchld).then_some(Signal::SIGCHLD));
        if own.is_some_and(Signal::is_real_time) {
            budget.is_for(parent.about.limit(at, Resource::PendingSignals).soft)
        }
        let about = Sender::AChild {
            child: pid,
            did: over.how.into(),
        };
        let mut sent = FromAChild::new(own, about);
        // The orphans come first, as on real Linux, and one SIGCHLD is for all of them.
        if let TheOrphans::AreItsOwnNow(Some(orphan)) = orphans
            && !wrong!(ItsOwnSignalHidesTheOrphans)
        {
            sent = sent.and_sigchld(orphan)
        }
        let process = self.process(parent.pid);
        let signals = &parent.signals;
        let (stays, rest, news) =
            signals.hears_of_a_child(at, process, sent, budget, |at, remains| {
                let mut stays = false;
                let ends = |all: &mut Children<S>| {
                    // In the same hold, or whoever waits there could find one without the others.
                    if let TheOrphans::AreItsOwnNow(_) = orphans {
                        all.orphans_are_here()
                    }
                    stays = all.ends(pid, over, remains)
                };
                (parent.children).pulse(at, ends, Children::all_is_told);
                stays
            });
        self.has_heard(at, parent, (rest, news), (budget, heard));
        stays
    }
    /// Tells a separate heir (not the dying process's parent) that orphans arrived.
    fn tell_heir(
        &self,
        at: &mut At<'_, FamilyL>,
        heir: &Ref<Member<S>>,
        about: Option<Sender>,
        budget: &mut signal::Budget<S>,
        unfinished: &mut Unfinished<S>,
    ) {
        let process = self.process(heir.pid);
        let sent = about
            .map(|about| FromAChild::default().and_sigchld(about))
            .unwrap_or_default();
        let ((), rest, news) = heir
            .signals
            .hears_of_a_child(at, process, sent, budget, |at, _| {
                (heir.children).pulse(at, Children::orphans_are_here, Children::all_is_told)
            });
        check(news.is_none(), "SIGCHLD ends no halt");
        unfinished.heir = ToldOfAChild::new(heir, Round::default(), rest);
    }
    /// Its parent has ended, and it's just getting another one. Or it's still there, and only the thread has left that had this child. If the
    /// child wants a signal then, it gets that: PR_SET_PDEATHSIG(2const). It does what it would do if `kill` had sent it.
    ///
    /// On real Linux nobody can see that the parent has ended before all of its children have their signal, nor the other way round. The
    /// first is so here too, because a parent leaves after its last child has. Whoever could see the second comes after the whole end:
    /// see [`Known::knows_of_half_an_end`].
    fn hears_of_its_parents_end(
        &self,
        at: &mut At<'_, FamilyL>,
        who: Pid,
        parent: Pid,
        (budget, heard): (&mut signal::Budget<S>, &mut Heard<S>),
    ) {
        let Some(child) = self.living(who).filter(|_| !wrong!(ADeathIsNoSignal)) else {
            return;
        };
        let process = self.process(who);
        let sent = (child.signals).hears_of_its_parent(at, process, parent, budget);
        self.has_heard(at, child, sent, (budget, heard))
    }
    /// Who gets the children of whoever is just [`Leaving`]: the nearest above it that wants orphans, or else the first process.
    /// PR_SET_CHILD_SUBREAPER(2const). Nobody does if that one isn't there any more. `below` is as far as somebody has looked already.
    ///
    /// If nobody at all wants orphans, that is one step. Otherwise it looks at so many processes in one hold and no more, however many there
    /// are above it. Nothing that counts can change before the next hold, so all of them see the family as it was in the first:
    ///
    /// - Nobody leaves who has been looked at, and nobody further up. All of these have a child, the one on the way down. So they have to
    ///   leave that one to somebody, and only one process at a time does so.
    /// - Nobody says that it wants orphans now, or none any more. Whoever does so helps first: see [`Member::says`].
    fn looks_for_an_heir(&self, at: &mut At<'_, FamilyL>, below: Pid) -> Heir {
        let nobody_does = self.want_orphans == 0 && !wrong!(AllAreAskedForNothing);
        if nobody_does || wrong!(NobodyElseWantsOrphans) {
            let first = Some(Pid::FIRST).filter(|first| below != *first);
            return Heir::Is(first.filter(|first| self.living(*first).is_some()));
        }
        let at_once = if wrong!(TheWholeWayInOneHold) {
            usize::MAX
        } else {
            AT_ONCE
        };
        let mut below = below;
        for _ in 0..at_once {
            let Some(above) = self.stands_with(below) else {
                return Heir::Is(None);
            };
            let wants = above.about.orphans(at);
            let is_found = above.pid == Pid::FIRST || wants == Orphans::ComeHere;
            if is_found || wrong!(OrphansGoOneUp) {
                return Heir::Is(Some(above.pid));
            }
            below = above.pid
        }
        if wrong!(FarAwayIsNobody) {
            return Heir::Is(Some(Pid::FIRST));
        }
        Heir::IsAbove(below)
    }
    /// What `who` says about orphans has changed.
    fn hears_a_wish(&mut self, who: Pid, before: Orphans, now: Orphans) {
        const WRONG: &str = "more have stopped wanting orphans than ever began";
        let is_new = before != now || now == Orphans::ComeHere && wrong!(AWishCountsTwice);
        if who == Pid::FIRST || !is_new {
            return;
        }
        let so_many = match now {
            Orphans::ComeHere => self.want_orphans.checked_add(1),
            Orphans::GoOn => self.want_orphans.checked_sub(1),
        };
        self.want_orphans = must(so_many, WRONG)
    }
    /// Whether `who` may have seen a part of the end that is just going on: its child leaves, or somebody leaves it orphans. One of these
    /// may have its signal already, and may even have died of it.
    ///
    /// As long as nobody knows who gets them, there is nothing to see.
    fn knows_of_half_an_end(&self, who: Pid) -> bool {
        self.leaving.as_ref().is_some_and(|leaving| {
            let Heir::Is(heir) = leaving.heir else {
                return false;
            };
            let parent = self.stands_with(leaving.who.pid).map(|parent| parent.pid);
            let parent = parent.filter(|_| !wrong!(OnlyTheHeirHelps));
            let heir = heir.filter(|_| !wrong!(OnlyTheParentHelps));
            [heir, parent].contains(&Some(who))
        })
    }
    /// The same process as `who`, and it lives. Its number may be somebody else's by now.
    fn knows(&self, who: &Member<S>) -> bool {
        let its = self.living(who.pid);
        its.is_some_and(|its| ptr::eq(&raw const **its, who) || wrong!(ANumberIsEnough))
    }
}

/// Who was told of a signal in a hold of the family's lock, and what is still to do for that.
type Told<S> = (Ref<Member<S>>, signal::Rest<S>);
/// Signals for processes with so many threads that a hold hasn't looked at all of them. Each of those who can hear of something in one hold
/// has a place of its own, so there is always one.
struct Unfinished<S: Sys> {
    /// It has got another parent, and wanted to hear of that. The hold ends with the first whose signal isn't finished.
    ///
    /// Or its child has left. If it's the heir too, it hears of both here. That is in a hold of its own, so the two share this place. A second one
    /// would take a sixth of what a function may have on its stack.
    child_or_parent: Heard<S>,
    /// It has got the children of whoever has left.
    heir: Option<ToldOfAChild<S>>,
}
impl<S: Sys> Unfinished<S> {
    const NOTHING: Self = Unfinished {
        child_or_parent: Heard::NOTHING,
        heir: None,
    };
}
/// What one hold of [`Known::leaves`] has done.
#[must_use]
struct AHold<S: Sys> {
    /// Whoever wanted to leave has left.
    is_done: bool,
    /// Drop them once the lock is open.
    gone: (Option<Person<S>>, Option<Leaving<S>>),
    /// For when the lock is open.
    unfinished: Unfinished<S>,
}
impl<S: Sys> AHold<S> {
    /// Nothing has happened yet, and nothing has to.
    const BEGINS: Self = AHold {
        is_done: true,
        gone: (None, None),
        unfinished: Unfinished::NOTHING,
    };
    /// Whoever hears of something in this hold hears of all of it. `between` comes before each hold that this takes.
    // In a function of its own, or whoever helps would have room for what is heard twice on its stack.
    #[inline(never)]
    fn finish<H: Level>(&mut self, at: &mut At<'_, H>, between: fn(&mut At<'_, H>)) {
        let Unfinished {
            child_or_parent,
            heir,
        } = &mut self.unfinished;
        ToldOfAChild::finishes(heir.take(), at, between);
        mem::replace(child_or_parent, Heard::NOTHING).finishes(
            at,
            &mut signal::Budget::of_one_hold(),
            between,
        )
    }
}
impl<S: Sys> Known<S> {
    /// The place of a process in the container, which waits with it until it has left.
    fn keeps_the_place(&mut self, who: &Member<S>, its: &mut Option<OneThread<S>>) {
        if its.is_some()
            && self.knows(who)
            && let Some(number) = self.people.get_mut(&who.pid)
            && let Person::Lives { place, .. } = &mut number.person
        {
            *place = its.take()
        }
    }
    /// One step for `who`, which has ended and leaves its family. It says whether that was the last one. Each step is a hold of the
    /// lock, and between two of them the caller does what others want of its CPU.
    ///
    /// Whoever ends while another one is still [`Leaving`] does the next step for that one, and the next, until it's its own turn. So whoever
    /// has seen a part of an end can't end before the whole of it, and nor can anybody whom it tells or kills. On real Linux too an end is
    /// over before the next one begins. All of that needs the family's lock anyway, so it costs no time that anybody else could have used.
    fn leaves(&mut self, at: &mut At<'_, FamilyL>, who: &Member<S>, how: Status) -> AHold<S> {
        let mut hold = AHold::BEGINS;
        let process = match self.knows(who).then(|| self.found_one(who.pid)).flatten() {
            Some(Found::Lives { process, .. }) => process,
            Some(Found::Over) | None => None,
        };
        (who.signals).are_over(at, who, process.map(|process| &**process));
        let is_its = |leaving: &Leaving<S>| ptr::eq(&raw const *leaving.who, who);
        if !self.leaving.as_ref().is_some_and(is_its) {
            if !self.knows(who) {
                // Somebody else has done the rest.
                return hold;
            }
            let is_first = self.leaving.is_none();
            let has_children = !who.children.with(at, |all, _| all.is_empty());
            let takes_long = has_children || self.unties_its_own(who.pid).is_some();
            if !takes_long && (is_first || wrong!(AnEndOvertakesAnother)) {
                self.leaves_alone(at, who.pid, how, &mut hold);
                return hold;
            }
            if takes_long && (is_first || wrong!(TwoLeaveAtOnce)) {
                self.begins_to_leave(at, who.pid, how)
            }
        }
        if wrong!(AHelperTellsItsOwnUse)
            && let Some(leaving) = &self.leaving
        {
            let its = who.children.with(at, |all, _| all.its);
            leaving.who.children.with(at, |all, _| all.its = its)
        }
        self.goes_on(at, who, &mut hold);
        hold
    }
    /// It has no children, nobody stands in its group, and nobody else is leaving. Separate so `leaves` keeps its own stack small.
    #[inline(never)]
    fn leaves_alone(
        &mut self,
        at: &mut At<'_, FamilyL>,
        pid: Pid,
        how: Status,
        hold: &mut AHold<S>,
    ) {
        let does = (&mut signal::Budget::of_one_hold(), &mut hold.unfinished);
        hold.gone.0 = Some(self.loses(at, pid, how, None, does));
    }
    /// It has children, or somebody stands in its group, and nobody else is leaving. A function of its own, so that its caller has no room for this on its stack.
    #[inline(never)]
    fn begins_to_leave(&mut self, at: &mut At<'_, FamilyL>, who: Pid, how: Status) {
        let who = must(self.living(who), "it lives").clone();
        let batches = who.children.with(at, |all, _| all.next.batch);
        self.leaving = Some(Leaving::new(who, how, batches))
    }
    /// The next step of whoever is just leaving.
    fn goes_on(&mut self, at: &mut At<'_, FamilyL>, for_whom: &Member<S>, hold: &mut AHold<S>) {
        let mut leaving = must(self.leaving.take(), "somebody is leaving");
        let does = (&mut signal::Budget::of_one_hold(), &mut hold.unfinished);
        hold.gone.0 = leaving.goes_on(self, at, does);
        hold.is_done = leaving.is_over && ptr::eq(&raw const *leaving.who, for_whom);
        let place = if leaving.is_over {
            &mut hold.gone.1
        } else {
            &mut self.leaving
        };
        *place = Some(leaving)
    }
}

/// What a process says about itself that counts when somebody ends.
#[derive(Clone, Copy)]
enum Says {
    /// Whether it wants orphans.
    Orphans(Orphans),
    /// What this thread wants its process to hear when its parent ends.
    ItsParent(Nth, AtItsParentsEnd),
}
/// Who is on its way out when a thread leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Goes {
    /// Only this thread. The program goes on.
    ItAlone,
    /// The whole process, one thread after the other. All of its children hear of that once, when it leaves its family.
    ItsProcess,
}

/// The children of a process that has ended go to its heir, dead or alive, in the order in which they had come. If there is none any more,
/// nobody will ever wait for them.
///
/// **Processes leave one after the other,** so as long as this one leaves, nobody else does.
///
/// On real Linux all of this is one step, however many children it has, and however far up its heir is. Here the first holds look for that
/// one ([`Known::looks_for_an_heir`]), and then only so many change their parent in one hold. Until their parent itself has left, in the
/// last of these holds, they are its children for everybody. See [`Children::coming`].
///
/// Only the signal that a child wants at its parent's end comes in the same hold as its new parent, and so before that last one. Whoever
/// may have seen it helps their parent to leave before it hears anything else: [`Known::knows_of_half_an_end`].
///
/// If the heir ignores SIGCHLD in that last hold, nobody will wait for those that have ended already. They stay behind until their
/// parent has left, and one SIGCHLD in that same hold is for all of them. Then they go. Each time whoever sleeps in a wait of the heir
/// looks again, because it may mean one of them, but no signal comes any more.
struct Leaving<S: Sys> {
    who: Ref<Member<S>>,
    how: Status,
    heir: Heir,
    /// The last batch that its own children are in.
    batches: Batch,
    /// A group that may be orphaned now.
    unties: Option<Unties>,
    /// Its own group has been asked too. That comes last, because its children may be in there.
    has_asked_its_own: bool,
    has_left: bool,
    /// It has left, and none of its children is here any more.
    is_over: bool,
}
/// Who gets the children of one that has ended. On real Linux too it's whoever wants them at that moment.
#[derive(Clone, Copy)]
enum Heir {
    /// Neither this one nor anybody below it. The next hold looks further up.
    IsAbove(Pid),
    /// `None` if nobody is there any more.
    Is(Option<Pid>),
}
impl<S: Sys> Leaving<S> {
    fn new(who: Ref<Member<S>>, how: Status, batches: Batch) -> Self {
        Leaving {
            heir: Heir::IsAbove(who.pid),
            who,
            how,
            batches,
            unties: None,
            has_asked_its_own: false,
            has_left: false,
            is_over: false,
        }
    }
    /// One hold. Drop what comes back once the lock is open.
    #[must_use]
    fn goes_on(
        &mut self,
        known: &mut Known<S>,
        at: &mut At<'_, FamilyL>,
        does: (&mut signal::Budget<S>, &mut Unfinished<S>),
    ) -> Option<Person<S>> {
        if let Heir::IsAbove(below) = self.heir {
            self.heir = known.looks_for_an_heir(at, below)
        }
        let heir = match self.heir {
            Heir::IsAbove(_) => return None,
            Heir::Is(_) if wrong!(OrphansAreNobodys) => None,
            Heir::Is(heir) => heir,
        };
        if let Some(unties) = self.unties.take() {
            let (budget, unfinished) = does;
            let does = (budget, &mut unfinished.child_or_parent);
            self.unties = known.unties(at, unties, self.who.pid, does);
            return None;
        }
        // It can't have gone once it has got one of these. Then it has children, and waits for its turn.
        let heir = heir.and_then(|heir| known.living(heir).cloned());
        let gone = if self.has_left {
            self.leaves_the_rest(known, at, heir.as_deref());
            None
        } else {
            self.leaves_some(known, at, heir.as_deref(), does)
        };
        let nobody = self.who.children.with(at, |all, _| all.is_empty());
        self.is_over = self.has_left && (nobody || wrong!(TheDeadStayBehind));
        gone
    }
    /// So many that the heir gets, or that nobody gets. If there is no more such child, their parent leaves too.
    fn leaves_some(
        &mut self,
        known: &mut Known<S>,
        at: &mut At<'_, FamilyL>,
        heir: Option<&Member<S>>,
        (budget, unfinished): (&mut signal::Budget<S>, &mut Unfinished<S>),
    ) -> Option<Person<S>> {
        let dead_stay = heir.is_some_and(|heir| {
            heir.signals.what_remains(at) == Remains::Status || wrong!(IgnoredOrphanStays)
        });
        let at_once = if wrong!(AllOrphansInOneHold) {
            usize::MAX
        } else {
            AT_ONCE
        };
        for _ in 0..at_once {
            if let Some(heir) = heir.filter(|_| !dead_stay && !wrong!(IgnoredHalfwayStays))
                && self.takes_a_dead_one_back(at, heir)
            {
                continue;
            }
            let one = (self.who.children).with(at, |all, _| {
                let mut alive = all.alive().iter();
                match alive.find_map(|&half| all.loses_first(half)) {
                    None if dead_stay => all.loses_first(Half::Over),
                    living => living,
                }
            });
            let Some((pid, place, child)) = one else {
                if !mem::replace(&mut self.has_asked_its_own, true) {
                    self.unties = known.unties_its_own(self.who.pid);
                    if self.unties.is_some() {
                        return None;
                    }
                }
                self.has_left = true;
                let heir = heir.map(|heir| heir.pid);
                let does = (budget, unfinished);
                return Some(known.loses(at, self.who.pid, self.how, heir, does));
            };
            match known.people.get_mut(&pid).map(|number| &mut number.person) {
                Some(Person::Lives { parent, .. } | Person::Left { parent, .. }) => {
                    *parent = heir.map(|heir| heir.pid)
                }
                Some(Person::Comes | Person::Thread { .. } | Person::OnlyAName(_)) | None => {
                    stop("a child that nobody knows")
                }
            }
            if let Some(heir) = heir {
                let from = (self.who.pid, self.batches);
                (heir.children).with(at, |all, _| all.gets_an_orphan(place, pid, child, from));
                if wrong!(EachHasItsOwnBudget) {
                    *budget = signal::Budget::of_one_hold()
                }
                let does = (&mut *budget, &mut unfinished.child_or_parent);
                known.hears_of_its_parents_end(at, pid, self.who.pid, does);
                if wrong!(ADeadOrphanIsHeardTooEarly) {
                    let process = known.process(heir.pid);
                    let from = Sender::Process(heir.pid);
                    let sent = FromAChild::new(Some(Signal::SIGCHLD), from);
                    let _ = (heir.signals).hears_of_a_child(at, process, sent, budget, |_, _| ());
                }
            }
            self.unties = known.has_another_parent(at, &self.who, pid);
            if self.unties.is_some() || !unfinished.child_or_parent.is_nothing() {
                return None;
            }
        }
        None
    }
    /// The heir has begun to ignore SIGCHLD in between, and had one that has ended.
    // In a function of its own, or the caller would have room for two children on its stack.
    #[inline(never)]
    fn takes_a_dead_one_back(&self, at: &mut At<'_, FamilyL>, heir: &Member<S>) -> bool {
        let one = (heir.children).with(at, |all, _| all.gives_a_dead_one_back());
        let Some((pid, place, child)) = one else {
            return false;
        };
        (self.who.children).with(at, |all, _| all.puts(place, pid, child));
        true
    }
    /// Those that have ended, and that nobody will wait for.
    fn leaves_the_rest(
        &mut self,
        known: &mut Known<S>,
        at: &mut At<'_, FamilyL>,
        heir: Option<&Member<S>>,
    ) {
        for _ in 0..AT_ONCE {
            let one = (self.who.children).with(at, |all, _| all.loses_first(Half::Over));
            let Some((pid, _, child)) = one else {
                return;
            };
            drop(known.forgets(at, pid));
            if let Some(heir) = heir {
                if wrong!(EachOfTheRestIsHeard) {
                    let process = known.process(heir.pid);
                    let from = Sender::Process(heir.pid);
                    let sent = FromAChild::new(Some(Signal::SIGCHLD), from);
                    let _ = (heir.signals).hears_of_a_child(
                        at,
                        process,
                        sent,
                        &mut signal::Budget::of_one_hold(),
                        |_, _| (),
                    );
                }
                let ended = OfAChild {
                    pid,
                    child: child.of_another(),
                    is_there: false,
                    has_ended: true,
                };
                let ended = Some(ended).filter(|_| !wrong!(ADeadOrphanGoesUnheard));
                (heir.children).pulse(at, |all| all.news.child = ended, Children::all_is_told)
            }
        }
    }
}

/// A process, as its family knows it: its number, and its own children.
///
/// The family keeps it from its fork until it has left, and it keeps the family. So whoever doesn't leave stays for ever.
pub(crate) struct Member<S: Sys> {
    all: &'static Families<S>,
    family: Ref<Family<S>>,
    pid: Pid,
    /// Where it waits before its first instruction, if its parent has something to do first: [`Unborn::begins_behind_its_parent`].
    begins: Gate<MayBegin, ObjectL, S>,
    children: Gate<Children<S>, ObjectL, S>,
    /// Whoever sends it a signal finds it in the family, so they are here. They have a piece of memory of their own, or a member would need more
    /// than 1 KiB. It's there before anybody can find the member, and goes only with it. So nobody asks whether it's there.
    pub(crate) signals: Ref<signal::OfProcess<S>>,
    /// Where its alarm waits for its time. What it's set to is with the signals, and whoever changes it has their lock.
    pub(crate) timer: Timer<S>,
    /// The same goes for whoever asks about it.
    pub(crate) about: Ref<About<S>>,
}
/// The time of its alarm has come, or that of an earlier one: setitimer(2).
impl<S: Sys> Timed for Member<S> {
    type P = S;
    type Ref = Ref<Self>;
    /// No program of Linux reads the time in a page of its container yet (#5402). Whoever gives them one names that container here.
    fn owed(&self) -> Option<&Owed<S>> {
        None
    }
    fn time_is_over(this: &Ref<Self>, at: &mut At<'_, Drain>, now: Ticks) {
        Self::hears_if_it_lives(this, at, |member, at, process, budget| {
            member.signals.rings(at, now, process, member, budget)
        })
    }
}
/// What is left of a signal for one process, and whether that goes on after a halt.
type SoFar<S> = (Option<signal::Rest<S>>, Option<OfAHalt>);
/// Signals that come from no call, at a drain point.
impl<S: Sys> Member<S> {
    /// SIGIO, because there is news at a file that this process owns. Nobody has sent it, as far as a handler hears *(record: `unix_pair_owner`)*. `still`
    /// is asked in the hold of the family's lock in which the signal comes. If it says no, nothing comes.
    pub(crate) fn hears_of_a_file(
        this: &Ref<Self>,
        at: &mut At<'_, Drain>,
        still: impl FnOnce(&mut At<'_, FamilyL>) -> bool,
    ) {
        let message = Message {
            signal: Signal::SIGIO,
            to: signal::To::Process,
            from: Sender::TheKernel.into(),
        };
        Self::hears_if_it_lives(this, at, |member, at, process, budget| {
            if !still(at) {
                return (None, None);
            }
            member.is_told(at, process, message, signal::Needs::NoRoom, budget)
        })
    }
    /// Once this is back, every signal from before has come: each comes in a hold of the family's lock.
    pub(crate) fn lets_others_finish<H: Level>(&self, at: &mut At<'_, H>) {
        self.family.known.with(at, |_, _| {})
    }
    /// `tells` runs in the hold of the family's lock that has found it alive.
    fn hears_if_it_lives(
        this: &Ref<Self>,
        at: &mut At<'_, Drain>,
        tells: impl FnOnce(
            &Ref<Self>,
            &mut At<'_, FamilyL>,
            Option<&Ref<Process<S>>>,
            &mut signal::Budget<S>,
        ) -> SoFar<S>,
    ) {
        let mut heard = Heard::NOTHING;
        this.family.known.with(at, |known, at| {
            let found = known.knows(this).then(|| known.found_one(this.pid));
            let Some(Some(Found::Lives { member, process })) = found else {
                return;
            };
            let mut budget = signal::Budget::of_one_hold();
            let sent = tells(member, at, process, &mut budget);
            known.has_heard(at, member, sent, (&mut budget, &mut heard))
        });
        heard.finishes(
            at,
            &mut signal::Budget::of_one_hold(),
            signal::goes_on_at_once,
        )
    }
    /// Whoever has this number now, if that's a process that lives.
    pub(crate) fn one(&self, at: &mut At<'_, Top>, pid: Pid) -> Option<Ref<Self>> {
        (self.family.known).with(at, |known, _| known.living(pid).cloned())
    }
    pub(crate) fn lives(&self, at: &mut At<'_, Top>) -> bool {
        self.family.known.with(at, |known, _| known.knows(self))
    }
}
impl<S: Sys> Member<S> {
    /// What it needs to hear of its process's CPU time.
    pub(crate) fn wants_its_work(
        this: &Ref<Self>,
        at: &mut At<'_, Top>,
    ) -> Result<Ref<signal::AtWork<S>>, TakeError> {
        Ref::new(at, &this.all.at_work, signal::AtWork::of(this))
    }
    /// Its process has used so much CPU time. `which` says in the family's lock whether that brings a signal, for its process.
    pub(crate) fn hears_of_its_work(
        &self,
        at: &mut At<'_, Drain>,
        which: impl FnOnce(&mut At<'_, FamilyL>, &Process<S>) -> Option<Signal>,
    ) {
        let mut heard = Heard::NOTHING;
        self.family.known.with(at, |known, at| {
            let found = known.knows(self).then(|| known.found_one(self.pid));
            let Some(Some(Found::Lives { member, process })) = found else {
                return;
            };
            let Some(signal) = process.and_then(|process| which(at, process)) else {
                return;
            };
            let message = Message {
                signal,
                to: signal::To::Process,
                from: Sender::ATimer.into(),
            };
            let mut budget = signal::Budget::of_one_hold();
            let sent = member.signals.tells(at, process, message, &mut budget);
            known.has_heard(at, member, sent, (&mut budget, &mut heard))
        });
        heard.finishes(
            at,
            &mut signal::Budget::of_one_hold(),
            signal::goes_on_at_once,
        )
    }
}
impl<S: Sys> Pooled for Member<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// A child with its number, and room for it wherever its parent will look. Nobody can find it yet.
#[must_use = "its number is taken: `commit` it, or it `never_comes`"]
pub(crate) struct Unborn<S: Sys> {
    member: Ref<Member<S>>,
    place: Place<S>,
    at_its_end: Option<Signal>,
    /// To its parent, by the time when the fork began.
    sent_to_many: signal::SentToMany,
    /// It hears [`BEGINS`].
    has_to_begin: bool,
}
impl<S: Sys> Unborn<S> {
    pub(crate) fn member(&self) -> &Ref<Member<S>> {
        &self.member
    }
    /// It has something to do before its program's first instruction, and hears so.
    pub(crate) fn begins_with_an_alert(&mut self) {
        self.has_to_begin = true
    }
    /// Its parent has something to do first, once the child is there. The child waits until its parent says
    /// [`may_begin`](Member::may_begin). So its parent has to, also if it has been killed by then.
    pub(crate) fn begins_behind_its_parent(&mut self, at: &mut At<'_, Top>) {
        self.begins_with_an_alert();
        self.member.begins.with(at, |begins, _| begins.0 = false)
    }
}
/// Whether a process may begin. Only its parent says so, once, and nobody takes it back.
struct MayBegin(bool);
impl State for MayBegin {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "its parent, which has something to do first";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0 || wrong!(TheParentHearsTooLate)
    }
    fn take(&mut self, _: &(), _: &()) {}
}
/// What a child hears that has something to do before its program begins. It's told in the hold in which the child comes, so it
/// can't be too late, whatever its parent does next. The other alert is that of `signal/state.rs`.
pub(crate) const BEGINS: Alert = Alert::new(2);
/// A number that nobody else has, and room for its signal state, for another thread of a process. Nobody can find it yet.
#[must_use = "its number is taken: it `has_a_thread`, or it `never_comes`"]
pub(crate) struct Newcomer<S: Sys> {
    number: Pid,
    begins: Begins,
    signal_place: signal::ThreadPlace<S>,
    nth: Nth,
    /// Its maker has a descriptor of it already.
    end: Option<Ref<End<S>>>,
}
/// Who a thread is: its place among its process's threads, which never changes, and the number that its program knows. That one changes
/// if the thread gets its process's name, in the same hold in which the family hears of it. Nobody else keeps it.
pub(crate) struct Called<S: Sys> {
    nth: Nth,
    /// Only the thread itself reads it, and only [`Member::gives_its_name_to`] writes it, for the thread that calls.
    number: S::U64,
}
impl<S: Sys> Called<S> {
    pub(crate) fn new(number: Pid, nth: Nth) -> Self {
        let number = S::U64::new(number.get().into());
        Called { nth, number }
    }
    /// The first thread of a process has its number.
    pub(crate) fn as_the_first(of: Pid) -> Self {
        Called::new(of, Nth::FIRST)
    }
    pub(crate) fn nth(&self) -> Nth {
        self.nth
    }
    pub(crate) fn tid(&self) -> Tid {
        Tid::first_of(self.number())
    }
    /// Where its children stand if it wasn't the oldest thread when it made them.
    pub(crate) fn row(&self) -> RowOf {
        RowOf(self.nth)
    }
    fn number(&self) -> Pid {
        must(Pid::new(low_half(self.number.load(Relaxed))), IS_A_NUMBER)
    }
    fn has_the_name_of(&self, process: Pid) {
        self.number.store(process.get().into(), Relaxed)
    }
}
/// Its process's name is for another thread of that process than the first, and this isn't one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotAnother;
/// How a new thread comes to its program's first instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Begins {
    AtOnce,
    /// It has something to do before that, and hears [`BEGINS`].
    WithAnAlert,
}
impl<S: Sys> Newcomer<S> {
    pub(crate) fn tid(&self) -> Tid {
        Tid::first_of(self.number)
    }
}
/// Why a fork comes to nothing in its last step.
#[derive(Debug)]
pub(crate) enum NotNow {
    Killed(Killed),
    /// This process has a signal to take first, which was sent to many.
    Signal,
}
impl From<Killed> for NotNow {
    fn from(why: Killed) -> Self {
        NotNow::Killed(why)
    }
}
/// Why there can be no child.
pub(crate) enum NoChild {
    NoMemory,
    /// The thread that wanted one was killed while it waited for memory.
    Killed(Killed),
    /// Every number is taken.
    NoNumber,
    /// This process has a signal to take first.
    Signal,
}
impl From<TakeError> for NoChild {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoMemory.into(),
            TakeError::Killed(why) => NoChild::Killed(why),
        }
    }
}
impl From<NoMemory> for NoChild {
    fn from(_: NoMemory) -> Self {
        NoChild::NoMemory
    }
}
impl<S: Sys> Member<S> {
    pub(crate) fn pid(&self) -> Pid {
        self.pid
    }
    /// For a descriptor of whoever has this number now.
    pub(crate) fn opens(
        &self,
        at: &mut At<'_, Top>,
        who: Tid,
        is: IsOf,
    ) -> Result<Opened<S>, NotOpened> {
        let ends = &self.all.ends;
        // Most have none yet, and nobody can take memory in the hold.
        let new = match is {
            IsOf::Process => None,
            IsOf::Thread => Some(Ref::new(at, &ends.of_threads, End::of_a_new_one())?),
        };
        let found = (self.family.known).with(at, |known, _| {
            let found = known.find(who).ok_or(NotOpened::Nobody)?;
            let is_first = found.is_first() || wrong!(AThreadIsItsProcess);
            let number = match is {
                IsOf::Process if !is_first => return Err(NotOpened::IsAThread),
                IsOf::Process => found.process,
                IsOf::Thread => who.as_any_of_a_process(),
            };
            let birth = known.birth_of(number);
            let person = known.people.get_mut(&number).map(|it| &mut it.person);
            let end = match person {
                Some(Person::Thread { end, .. }) => {
                    let new = new.as_ref().ok_or(NotOpened::IsAThread)?;
                    if wrong!(TheNextDescriptorTakesAThreadsEnd) {
                        *end = None
                    }
                    ItsEnd::Thread(end.get_or_insert_with(|| new.clone()).clone())
                }
                Some(person) => ItsEnd::Process(person.about().ok_or(NotOpened::Nobody)?.clone()),
                None => return Err(NotOpened::Nobody),
            };
            Ok((number, birth, end))
        });
        let (number, birth, end) = found?;
        let watched = end.end().watched(at, ends)?;
        Ok(Opened {
            number,
            birth,
            is,
            end,
            watched,
        })
    }
    /// For a descriptor of a child that nobody can find yet: `CLONE_PIDFD`.
    pub(crate) fn opens_a_child(
        &self,
        at: &mut At<'_, Top>,
        child: &Member<S>,
    ) -> Result<Opened<S>, TakeError> {
        let number = child.pid;
        let birth = (self.family.known).with(at, |known, _| known.birth_of(number));
        Ok(Opened {
            number,
            birth,
            is: IsOf::Process,
            watched: child.watched(at)?,
            end: ItsEnd::Process(child.about.clone()),
        })
    }
    /// The same for another thread of this process.
    pub(crate) fn opens_a_thread(
        &self,
        at: &mut At<'_, Top>,
        new: &mut Newcomer<S>,
    ) -> Result<Opened<S>, TakeError> {
        let (number, ends) = (new.number, &self.all.ends);
        let end = Ref::new(at, &ends.of_threads, End::of_a_new_one())?;
        let watched = end.watched(at, ends)?;
        let birth = (self.family.known).with(at, |known, _| known.birth_of(number));
        new.end = Some(end.clone());
        Ok(Opened {
            number,
            birth,
            is: IsOf::Thread,
            end: ItsEnd::Thread(end),
            watched,
        })
    }
    /// For whoever gets a descriptor of it.
    pub(crate) fn watched(
        &self,
        at: &mut At<'_, Top>,
    ) -> Result<Ref<Watching<Stage, S>>, TakeError> {
        self.about.end.watched(at, &self.all.ends)
    }
    /// Its parent is done with what it had to do first.
    pub(crate) fn may_begin(&self, at: &mut At<'_, Top>) {
        self.begins.with(at, |begins, _| begins.0 = true)
    }
    /// Comes back once this process, which asks, may begin, or has been killed before.
    pub(crate) fn waits_for_its_parent(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<(), Killed> {
        match self.begins.wait(at, me, (), Until::default()) {
            Ok(()) => Ok(()),
            Err(Ended::Killed(why)) => Err(why),
            Err(Ended::Attention(_) | Ended::TimedOut) => {
                stop("a child that begins waits for its parent, and for nothing else")
            }
        }
    }
    /// For the next program of this process, whose handlers go back there: [`About::way_back`].
    pub(crate) fn new_memory(
        &self,
        at: &mut At<'_, Top>,
        way_back: Option<UserVa>,
        program: ItsProgram<S>,
    ) -> Result<Ref<OfTheMemory<S>>, TakeError> {
        OfTheMemory::new(at, &self.all.memories, way_back, program)
    }
    /// `None` if that is outside the container, or has gone with it.
    ///
    /// One that wants a signal at its parent's end may have it already while that one is still leaving. Then this helps it to leave, and
    /// says who comes after it.
    pub(crate) fn parent(&self, at: &mut At<'_, Top>) -> Option<Pid> {
        self.helps_until(at, |known, at| {
            check(known.knows(self), ASKS);
            let Some(parent) = known.stands_with(self.pid) else {
                return Some(None);
            };
            let still = |all: &mut Children<S>, _: &mut At<'_, _>| all.still_of(self.pid);
            let leaves = known.leaving.is_some() && !wrong!(AnOrphanKnowsTooEarly);
            let still = leaves.then(|| parent.children.with(at, still)).flatten();
            let Some(first) = still else {
                return Some(Some(parent.pid));
            };
            let may_want = |all: &mut Children<S>, _: &mut At<'_, _>| all.may_want(self.pid);
            let may_know =
                parent.children.with(at, may_want) && !wrong!(ItHasTheSignalAndTheParent);
            (!may_know).then_some(Some(first))
        })
    }
    /// Whether anybody will hear of its end.
    pub(crate) fn has_a_parent(&self, at: &mut At<'_, Drain>) -> bool {
        (self.family.known).with(at, |known, _| known.stands_with(self.pid).is_some())
    }
    /// One hold of the family's lock after the other, until `asks` has an answer in one of them. Each before that is a step for whoever is
    /// just leaving. That one may have thousands of children, so others have this CPU between two of them.
    ///
    /// `asks` sees in the same hold what such a step has done. So whoever has helped with the last one doesn't have to help the next who
    /// leaves.
    fn helps_until<T>(
        &self,
        at: &mut At<'_, Top>,
        mut asks: impl FnMut(&mut Known<S>, &mut At<'_, FamilyL>) -> Option<T>,
    ) -> T {
        loop {
            let mut hold = None;
            let answer = (self.family.known).with(at, |known, at| {
                let at_once = asks(known, at);
                if at_once.is_some() {
                    return at_once;
                }
                let made = hold.insert(AHold::BEGINS);
                known.goes_on(at, self, made);
                asks(known, at)
            });
            if let Some(hold) = hold.as_mut() {
                hold.finish(at, signal::others_go_first::<S>);
            }
            drop(hold);
            if let Some(answer) = answer {
                return answer;
            }
            if !wrong!(AHelperNeverPauses) {
                S::pauses(&mut at.lend())
            }
        }
    }
    /// What there is to know about whoever has this number, dead or alive, and whether it is this process. `who` is `None` for this
    /// process. `None` comes back if nobody is called so.
    ///
    /// Both answers come from one hold of the family's lock, so a thread that leaves in between can't turn its own process into another
    /// one for `get_robust_list`, nor let a reused number pass another process for this one. Somebody may wait for it before the caller
    /// has looked. Then that was still true when it asked, as on Linux.
    pub(crate) fn finds(&self, at: &mut At<'_, Top>, who: Option<Tid>) -> Option<FoundAbout<S>> {
        let who = match who {
            Some(who) if !wrong!(EverybodyIsTheCaller) => who,
            _ => return Some(FoundAbout::Mine(self.about.clone())),
        };
        #[cfg(carrick_planted)]
        if wrong!(AboutIsCheckedTwice) {
            let about = (self.family.known).with(at, |known, _| {
                let found = known.find(who)?;
                known.people.get(&found.process)?.person.about().cloned()
            })?;
            let is_mine = (self.family.known).with(at, |known, _| {
                known
                    .find(who)
                    .is_some_and(|found| found.process == self.pid)
            });
            return Some(if is_mine && !wrong!(ItsNumberIsAnother) {
                FoundAbout::Mine(about)
            } else {
                FoundAbout::Another(about)
            });
        }
        (self.family.known).with(at, |known, _| {
            let found = known.find(who)?;
            let about = known.people.get(&found.process)?.person.about()?.clone();
            if found.process == self.pid && !wrong!(ItsNumberIsAnother) {
                Some(FoundAbout::Mine(about))
            } else {
                Some(FoundAbout::Another(about))
            }
        })
    }
    /// Where the thread with this number may run: sched_getaffinity(2). Whoever has ended still counts, until its parent has waited for
    /// it. `None` if nobody is called so. `Some(None)` if it's only about to begin, and nobody has kept it from any CPU.
    pub(crate) fn runs_where(&self, at: &mut At<'_, Top>, who: Tid) -> Option<Option<CpuSet>> {
        (self.family.known).with(at, |known, at| {
            let found = known.find(who)?;
            match &known.people.get(&found.process)?.person {
                Person::Lives { member, .. } => {
                    let its = member.signals.runs_where(at, found.nth?);
                    if its.is_some() || !found.is_first() {
                        return its.map(Some);
                    }
                    Some(member.signals.the_first_ran_on(at))
                }
                Person::Left { ran_on, .. } => Some(*ran_on),
                Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => None,
            }
        })
    }
    /// Whose clock a program may look at by its number: clock_getcpuclockid(3), pthread_getcpuclockid(3). That is any process in here, also
    /// one that has ended until somebody has waited for it, and any thread of this process. `caller` is the thread that asks.
    ///
    /// A process has the number of its first thread, and those of the others don't stand for it. But a thread that wants to know what its own
    /// process's clock shows may call that by its own number, and not if it only asks how fine that is *(record: `cpuclocks`)*.
    pub(crate) fn who_works(
        &self,
        at: &mut At<'_, Top>,
        caller: Tid,
        (whose, asks): (Worker, Asks),
    ) -> Option<Works<S>> {
        (self.family.known).with(at, |known, at| {
            let (Worker::Process(who) | Worker::Thread(who)) = whose;
            // 0 is nobody's number. It stands for whoever asks, and there any thread may mean its process.
            let is_named = who.is_some() || wrong!(NobodysNumberIsMine);
            let who = who.unwrap_or(caller);
            let found = known.find(who)?;
            let is_mine = found.process == self.pid;
            match (whose, &known.people.get(&found.process)?.person) {
                (Worker::Thread(_), Person::Lives { member, .. }) => {
                    let may = is_mine || wrong!(AnybodysThreadHasAClock);
                    let nth = found.nth.filter(|_| may)?;
                    member.signals.thread_of(at, nth).map(Works::Thread)
                }
                (Worker::Process(_), person) => {
                    let shows = asks == Asks::WhatItShows || wrong!(ItsOwnNumberIsAlwaysItsProcess);
                    let is_itself = who == caller && shows;
                    let may =
                        found.is_first() || is_itself || !is_named || wrong!(AnyThreadIsItsProcess);
                    match person {
                        Person::Lives { process, .. } if may => process.clone().map(Works::Process),
                        Person::Left { worked, .. } => Some(Works::Over(*worked)),
                        Person::Lives { .. }
                        | Person::Comes
                        | Person::Thread { .. }
                        | Person::OnlyAName(_) => None,
                    }
                }
                (
                    Worker::Thread(_),
                    Person::Comes
                    | Person::Thread { .. }
                    | Person::Left { .. }
                    | Person::OnlyAName(_),
                ) => None,
            }
        })
    }
    /// The thread with this number may only run there from now on: sched_setaffinity(2). The machine has some of these CPUs.
    ///
    /// Everybody finds only those of its own container. In there each program is root and may do this to everybody.
    ///
    /// This is one hold of the family's lock. So whoever ends keeps either what it had before, or this.
    pub(crate) fn sends(
        &self,
        at: &mut At<'_, Top>,
        who: Tid,
        to: CpuSet,
    ) -> Result<Sent<S>, Errno> {
        (self.family.known).with(at, |known, at| {
            let found = known.find(who).ok_or(Errno::ESRCH)?;
            if to.is_empty() {
                return Err(Errno::EINVAL);
            }
            let numbered = found.numbered();
            let its = known.people.get_mut(&found.process);
            match &mut must(its, ASKS).person {
                Person::Lives { member, .. } => {
                    let sent = found
                        .nth
                        .and_then(|nth| member.signals.sends(at, nth, numbered, to));
                    sent.ok_or(Errno::ESRCH)
                }
                Person::Left { ran_on, .. } => {
                    *ran_on = Some(to);
                    Ok(Sent::IsOver)
                }
                Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => Err(Errno::ESRCH),
            }
        })
    }
    fn group_now(&self, known: &Known<S>) -> Group {
        must(known.belongs(self.pid), ASKS).group
    }
    /// The group and the session of whoever has this number, dead or alive: getpgid(2), getsid(2). `who` is `None` for this process.
    /// `None` comes back if nobody is called so.
    pub(crate) fn belongs(&self, at: &mut At<'_, Top>, who: Option<Tid>) -> Option<Belongs> {
        (self.family.known).with(at, |known, _| {
            let who = match who {
                Some(who) => known.find(who)?.process,
                None => self.pid,
            };
            known.belongs(who)
        })
    }
    /// setpgid(2). A process moves itself or a child, also one that has ended. Both are in one session, and so is the group. That is
    /// there already, or it's the one that has the number of whoever moves. Whoever leads a session never leaves its group.
    ///
    /// Its parent can't move it any more once it has become another program, also if that was before it got this parent. It can
    /// still move itself.
    ///
    /// The page doesn't have these three, and Linux does (6.12, x86-64): whoever is no child is ESRCH even if the group is bad too. A
    /// leader hears EPERM even if it wouldn't move at all. And of two mistakes that a child makes, its session comes first, then
    /// that it is another program, and then the group. The number of a thread that isn't its process's first is EINVAL, whoever has it.
    pub(crate) fn moves(&self, at: &mut At<'_, Top>, to: ToGroup) -> Result<(), Stays> {
        self.beside_no_end(at, |known, at| {
            let who = match to.who {
                None => self.pid,
                Some(thread) => {
                    let found = known.find(thread).ok_or(Stays::NotMine)?;
                    if !found.is_first() && !wrong!(AThreadsNumberIsAProcess) {
                        return Err(Stays::IsAThread);
                    }
                    found.process
                }
            };
            if who == self.pid {
                // It runs, so nobody can have waited for it.
                let to = known.may_move(self.pid, who, None, to.group)?;
                let parent = known.stands_with(who).map(|parent| parent.pid);
                known.moves(at, who, parent, to);
                return Ok(());
            }
            #[cfg(carrick_planted)]
            if wrong!(AMoveLooksInAHoldOfItsOwn) {
                let child = |all: &mut Children<S>, _: &mut At<'_, _>| all.is_there(who).copied();
                let child = self.children.with(at, child).ok_or(Stays::NotMine)?;
                let to = known.may_move(self.pid, who, Some(child), to.group)?;
                known.moves(at, who, Some(self.pid), to);
                return Ok(());
            }
            // A wait of another thread takes a child that has ended, and needs only this lock for that. So the look and the move are
            // one hold of it.
            let mut said = Ok(());
            let looks_and_moves = |all: &mut Children<S>| {
                let child = all.is_there(who).copied();
                if child.is_none() && !(wrong!(AnybodyMovesAnybody) && known.belongs(who).is_some())
                {
                    return said = Err(Stays::NotMine);
                }
                said = known.may_move(self.pid, who, child, to.group).map(|to| {
                    known.is_in_another_group(who, to);
                    if !wrong!(AParentKnowsTheOldGroup) {
                        all.moves(who, to.group)
                    }
                })
            };
            (self.children).pulse(at, looks_and_moves, Children::all_is_told);
            said
        })
    }
    /// It runs another program from now on: execve(2). So its parent can't move it to another group any more: setpgid(2). And when
    /// it ends, its parent gets SIGCHLD, whatever that one has asked for. A plain wait sees it from now on, and one with
    /// `__WCLONE` doesn't. Whoever sleeps in a wait looks again only once it ends.
    ///
    /// The children that it has already send it SIGCHLD too from now on, whatever the old program asked for, and leave nothing if that
    /// one is ignored. No manual says so, but Linux does it (6.12, x86-64). Its waits see them as before.
    pub(crate) fn begins_again(&self, at: &mut At<'_, Top>) {
        #[cfg(carrick_planted)]
        if wrong!(AnExecTellsItsOldParent) {
            let known = &self.family.known;
            let parent = known.with(at, |known, _| known.stands_with(self.pid).cloned());
            if let Some(parent) = parent {
                (parent.children).with(at, |all, _| all.is_another(self.pid))
            }
            return;
        }
        self.family.known.with(at, |known, at| {
            if let Some(parent) = known.stands_with(self.pid) {
                (parent.children).with(at, |all, _| all.is_another(self.pid))
            }
            (self.children).with(at, |all, _| all.their_parent_is_another())
        })
    }
    /// setsid(2): a session of its own, and a group of its own in it. Not if there is a group with its number, also if it has left
    /// that itself, and if only those are in it that have ended (Linux 6.12, x86-64).
    pub(crate) fn begins_a_session(&self, at: &mut At<'_, Top>) -> Result<Session, Stays> {
        self.beside_no_end(at, |known, at| {
            let own = Belongs::to_itself(self.pid);
            if known.session_of(own.group).is_some() && !wrong!(ALeaderBeginsASession) {
                return Err(Stays::NotAllowed);
            }
            let parent = known.stands_with(self.pid).map(|parent| parent.pid);
            known.moves(at, self.pid, parent, own);
            Ok(own.session)
        })
    }
    /// The one thread with this number, if it belongs to `process` (when given). Found and acted on in one hold of the family's lock, so
    /// the thread can't leave or its process's number can't go to another in between.
    ///
    /// Says whether that thread was there. If not, it's ESRCH.
    fn reaches(
        &self,
        at: &mut At<'_, Top>,
        process: Option<Tid>,
        thread: Tid,
        act: impl FnOnce(&Known<S>, &mut At<'_, FamilyL>, Who),
    ) -> bool {
        let matches = |who: Who| process.is_none_or(|first| Tid::first_of(who.process) == first);
        #[cfg(carrick_planted)]
        if wrong!(TkillLooksTwice) {
            let Some(who) = (self.family.known).with(at, |known, _| {
                known.find(thread).filter(|who| matches(*who))
            }) else {
                return false;
            };
            return (self.family.known).with(at, |known, at| {
                let is_there = known.found_one(who.process).is_some();
                if is_there {
                    act(known, at, who)
                }
                is_there
            });
        }
        (self.family.known).with(at, |known, at| {
            let Some(who) = known.find(thread).filter(|who| matches(*who)) else {
                return false;
            };
            let is_there = known.found_one(who.process).is_some();
            if is_there {
                act(known, at, who)
            }
            is_there
        })
    }
    /// Everybody whom this process means by `whom`, as kill(2) has it. All of them are found in one hold of the family's lock, and
    /// `each` is called in that hold. So a process that forks meanwhile does so before it or after it: its child is among them,
    /// or its [`commit`](Member::commit) finds what `each` has left with the parent. Whoever is still to come isn't there yet.
    ///
    /// So this hold isn't cut into portions, as others are ([`AT_ONCE`]). With 2,000 processes every other CPU may wait 1.1 ms for it
    /// (KVM, `SLICE2.md`).
    ///
    /// `Everybody` is neither this process nor the first one: kill(2), "Notes".
    ///
    /// Says whether there was anybody. If not, it's ESRCH.
    #[cfg(test)]
    pub(crate) fn means(
        &self,
        at: &mut At<'_, Top>,
        whom: Whom,
        mut each: impl FnMut(&mut At<'_, FamilyL>, Pid, Found<'_, S>),
    ) -> bool {
        let left_out = |pid| {
            let first = pid == Pid::FIRST && !wrong!(EverybodyIsTheFirstToo);
            let me = pid == self.pid && !wrong!(EverybodyIsMeToo);
            whom == Whom::Everybody && (first || me)
        };
        self.family.known.with(at, |known, at| {
            let mut anybody = false;
            let highest = must(Pid::new(HIGHEST), IS_A_NUMBER);
            let (first, last, group) = match Means::new(whom, || self.group_now(known)) {
                // Any of its threads stands for it.
                Means::One(one) | Means::ThisOne(one, _) => {
                    let one = known
                        .find(Tid::first_of(one))
                        .map_or(one, |who| who.process);
                    (one, one, None)
                }
                Means::Group(group) => (Pid::FIRST, highest, Some(group)),
                Means::All => (Pid::FIRST, highest, None),
            };
            for (pid, person) in known.between(first, last) {
                let its = person.belongs().map(|its| its.group);
                let found = match person {
                    Person::Lives {
                        parent: Some(Pid::FIRST),
                        ..
                    } if known.leaving.is_some() && wrong!(OrphansOnTheirWayAreMissed) => continue,
                    Person::Lives {
                        member, process, ..
                    } => {
                        let process = process.as_ref();
                        Found::Lives { member, process }
                    }
                    Person::Left { .. } if !wrong!(WhoeverIsOverIsNobody) => Found::Over,
                    Person::Left { .. }
                    | Person::Comes
                    | Person::Thread { .. }
                    | Person::OnlyAName(_) => continue,
                };
                if (group.is_none() || its == group) && !left_out(pid) {
                    anybody = true;
                    each(at, pid, found)
                }
            }
            anybody
        })
    }
    /// Sends `signal` to everybody whom this process means by `whom`, as `kill(2)` has it. Says whether anybody is there.
    ///
    /// The container may have very many processes, and each of them very many threads. So one hold has only so many looks for all of them
    /// ([`signal::Budget`]). It ends with the first process whose signal isn't finished. That one is finished then, whether it stays in the
    /// group or not, and the next hold goes on with the next number.
    #[cfg(test)]
    pub(crate) fn send_to(
        &self,
        at: &mut At<'_, Top>,
        whom: Whom,
        signal: Option<Signal>,
        to: signal::To,
    ) -> Result<bool, signal::NotSent> {
        self.sends_as(at, whom, signal, to, Sender::Process(self.pid).into())
    }
    /// Somebody outside of the container sends this process a signal.
    pub(crate) fn is_asked(&self, at: &mut At<'_, Top>, signal: Signal) {
        let from = if wrong!(ItHasAskedItself) {
            Sender::Process(self.pid)
        } else {
            Sender::Outside
        };
        let (whom, to) = (Whom::One(self.pid), signal::To::Process);
        let sent = self.sends_as(at, whom, Some(signal), to, from.into());
        // It may have ended, and wait for its parent. That is as good.
        must(sent.ok(), "neither SIGINT nor SIGTERM stops anybody");
    }
    /// This one gets it, in the caller's hold of the family's lock.
    // In a function of its own, or its caller would have room for this too in a hold that goes through many processes.
    #[inline(never)]
    fn is_told(
        &self,
        at: &mut At<'_, FamilyL>,
        process: Option<&Ref<Process<S>>>,
        message: Message,
        needs: signal::Needs,
        budget: &mut signal::Budget<S>,
    ) -> (Option<signal::Rest<S>>, Option<OfAHalt>) {
        // If too many wait, nobody hears who has sent one by `tkill`, whichever signal it is *(record: `told_with_signals-full`)*.
        let is_by_tkill = matches!(message.from, signal::Comes::Its(Sender::ToOneThread(_)));
        if needs == signal::Needs::Room || is_by_tkill {
            budget.is_for(self.about.limit(at, Resource::PendingSignals).soft)
        }
        self.signals.tells(at, process, message, budget)
    }
    /// The same, and this is what its receiver hears about who has sent it.
    pub(crate) fn sends_as<W: Into<OfWhom>>(
        &self,
        at: &mut At<'_, Top>,
        whom: W,
        signal: Option<Signal>,
        to: signal::To,
        from: signal::Brings,
    ) -> Result<bool, signal::NotSent> {
        let whom = whom.into();
        #[cfg(carrick_planted)]
        if wrong!(AKillLooksTwice)
            && let OfWhom::These(Whom::One(one)) = whom
            && (self.family.known).with(at, |known, _| known.find(Tid::first_of(one)).is_none())
        {
            return Ok(false);
        }
        let highest = must(Pid::new(HIGHEST), IS_A_NUMBER);
        let mut anybody = false;
        let mut means = None;
        let most = match whom {
            OfWhom::These(Whom::One(_)) | OfWhom::ThisOne(..) => signal::AtMost::One,
            OfWhom::These(Whom::OwnGroup | Whom::Everybody | Whom::Group(_)) => {
                signal::AtMost::AsManyAsItLooksAt
            }
        };
        let comes = from.into();
        let needs = signal::Needs::new(signal, comes);
        let mut budget = signal::Budget::of_one_hold();
        loop {
            budget.renews(at, needs, most, from);
            let mut heard = Heard::NOTHING;
            let next = self.family.known.with(at, |known, at| {
                // Whom it means is what that was when the call began.
                let (first, last, group) =
                    *means.get_or_insert_with(|| match Means::of(whom, || self.group_now(known)) {
                        Means::ThisOne(one, _) => (one, one, None),
                        Means::One(one) => {
                            let process = known.find(Tid::first_of(one));
                            let one = process.map_or(one, |who| who.process);
                            (one, one, None)
                        }
                        Means::Group(group) => (Pid::FIRST, highest, Some(group)),
                        Means::All => (Pid::FIRST, highest, None),
                    });
                // Each hold asks this once more: it may have gone since the last one.
                if let OfWhom::ThisOne(one, birth) = whom
                    && !known.is_still(one, birth)
                {
                    return None;
                }
                for (pid, person) in known.between(first, last) {
                    if budget.is_empty() {
                        return Some(pid);
                    }
                    let found = self.means_one(known, whom, group, (pid, person));
                    anybody |= found.is_some();
                    let (Some(signal), Some(Found::Lives { member, process })) = (signal, found)
                    else {
                        if !wrong!(ClearIsFreeInBudget) {
                            budget.spends_one();
                        }
                        continue;
                    };
                    let message = Message {
                        signal,
                        to,
                        from: comes,
                    };
                    let sent = member.is_told(at, process, message, needs, &mut budget);
                    known.has_heard(at, member, sent, (&mut budget, &mut heard));
                    if !heard.is_nothing() {
                        return pid.after();
                    }
                }
                None
            });
            let is_the_last = !heard.is_nothing() && wrong!(AKillEndsWithALongOne);
            heard.finishes(at, &mut budget, signal::others_go_first::<S>);
            let Some(next) = next else {
                break;
            };
            means = means.map(|(_, last, group)| (next, last, group));
            if is_the_last || means.is_some_and(|(next, last, _)| next > last) {
                break;
            }
            signal::others_go_first::<S>(at)
        }
        budget.says_so()?;
        Ok(anybody)
    }
    /// Whether [`send_to`](Self::send_to) means this one: `group` if there is one, or else everybody.
    fn means_one<'a>(
        &self,
        known: &Known<S>,
        whom: OfWhom,
        group: Option<Group>,
        (pid, person): (Pid, &'a Person<S>),
    ) -> Option<Found<'a, S>> {
        let is_first = pid == Pid::FIRST && !wrong!(EverybodyIsTheFirstToo);
        let is_me = pid == self.pid && !wrong!(EverybodyIsMeToo);
        let is_left_out = whom == OfWhom::These(Whom::Everybody) && (is_first || is_me);
        let its = person.belongs().map(|its| its.group);
        if is_left_out || group.is_some() && its != group {
            return None;
        }
        match person {
            Person::Lives {
                parent: Some(Pid::FIRST),
                ..
            } if known.leaving.is_some() && wrong!(OrphansOnTheirWayAreMissed) => None,
            Person::Lives {
                member, process, ..
            } => Some(Found::Lives {
                member,
                process: process.as_ref(),
            }),
            Person::Left { .. } if !wrong!(WhoeverIsOverIsNobody) => Some(Found::Over),
            Person::Left { .. } | Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => {
                None
            }
        }
    }
    /// The family knows its first process from now on. A child's parent does that for it, in [`commit`](Member::commit).
    ///
    /// Before that process has a thread, so its launch can still fail. Then it [`never_ran`](Member::never_ran).
    pub(crate) fn begins(member: &Ref<Member<S>>, at: &mut At<'_, Top>) {
        let known = &member.family.known;
        known.with(at, |known, _| known.begins(member.clone(), None, None));
    }
    /// The first process has a thread from now on, and whoever finds it can reach it. For everybody else, that is so from the hold
    /// in which it comes.
    pub(crate) fn runs_on(&self, at: &mut At<'_, Top>, its: Forked<S>) {
        let Forked { process, thread } = its;
        let before = (self.family.known).with(at, |known, at| {
            let before = match known.people.get_mut(&self.pid) {
                Some(Number {
                    person: Person::Lives { process: slot, .. },
                    ..
                }) => slot.replace(process),
                _ => stop("a process that nobody knows runs"),
            };
            self.signals.runs_on(at, thread);
            before
        });
        check(before.is_none(), "a process has two first threads")
    }
    /// The process's object goes. If its thread has left, the family has forgotten it by now, and somebody else may have
    /// its number. If it never had one, that is still to do, or the two would keep each other for ever.
    pub(crate) fn never_ran(member: &Ref<Member<S>>, at: &mut At<'_, Drain>) {
        let gone = member.family.known.with(at, |known, at| {
            let still = known.living(member.pid)?;
            ptr::eq(&raw const **still, &raw const **member).then(|| known.forgets(at, member.pid))
        });
        drop(gone)
    }
    /// All that a child needs of its family. Nothing can run out after this. When it ends, it sends its parent `at_its_end`.
    pub(crate) fn expects(
        &self,
        at: &mut At<'_, Top>,
        caller: Nth,
        at_its_end: Option<Signal>,
        memory: Memory,
    ) -> Result<Unborn<S>, NoChild> {
        let (signals, held_back, name, sent_to_many) =
            self.signals.copy(at, caller)?.ok_or(NoChild::Signal)?;
        let signals = Ref::new(at, &self.all.signals, signals)?;
        let first_place = signal::ThreadPlace::new(at)?;
        let about = self.about_a_child(at, memory)?;
        let place = Place::new(at)?;
        let number = Vacant::new(at)?;
        let pid = (self.family.known).with(at, |known, _| known.takes_a_number(number));
        let pid = pid.ok_or(NoChild::NoNumber)?;
        signals.seed_first(at, first_place, held_back, name);
        if wrong!(AChildGetsItsParentsSignal) {
            let its = self.signals.at_its_parents_end(at, caller);
            signals.wants_at_its_parents_end(at, Nth::FIRST, its)
        }
        match (self.all).member(at, self.family.clone(), pid, signals, about) {
            Ok(member) => Ok(Unborn {
                member,
                place,
                at_its_end,
                sent_to_many,
                has_to_begin: false,
            }),
            Err(why) => {
                if !wrong!(NoMemoryKeepsTheNumber) {
                    self.never_came(at, pid)
                }
                Err(why.into())
            }
        }
    }
    // In a function of its own, or `expects` would have room for this beside the child's signals.
    #[inline(never)]
    fn about_a_child(
        &self,
        at: &mut At<'_, Top>,
        memory: Memory,
    ) -> Result<Ref<About<S>>, TakeError> {
        let its = (self.about).memory_of_a_child(at, memory, &self.all.memories)?;
        let about = self.about.for_a_child(at, its);
        Ref::new(at, &self.all.abouts, about)
    }
    /// The rest of its fork has failed.
    pub(crate) fn never_comes(&self, at: &mut At<'_, Top>, child: Unborn<S>) {
        self.never_came(at, child.member.pid)
    }
    fn never_came(&self, at: &mut At<'_, Top>, pid: Pid) {
        drop((self.family.known).with(at, |known, at| known.never_came(at, pid)))
    }
    /// The child is there from now on, and the whole family knows it before it runs. If this process has been killed, there never was
    /// one. The same goes if a signal has come meanwhile that was sent to many: what it does to this process it should do to the child
    /// as well, and that wasn't there yet. Whoever sends one later finds both, because all of this is one hold of the family's lock.
    ///
    /// A signal for this process alone doesn't stop a fork, as on real Linux. Otherwise a timer that is faster than a large fork would
    /// never let it come to its end.
    pub(crate) fn commit(
        &self,
        at: &mut At<'_, Top>,
        ready: ForkReady<'_, S>,
        child: Unborn<S>,
        by: Nth,
    ) -> Result<Pid, NotNow> {
        let Unborn {
            member,
            place,
            at_its_end,
            sent_to_many,
            has_to_begin,
        } = child;
        let pid = member.pid;
        let look = |at: &mut At<'_, _>| match self.signals.sent_to_many(at) == sent_to_many {
            false if !wrong!(GroupMissesTheNewChild) => Err(NotNow::Signal),
            _ => Ok(()),
        };
        #[cfg(carrick_planted)]
        if wrong!(FamilyHearsLater) {
            let known = &self.family.known;
            let forked = known.with(at, |_, at| ready.commit(at, look))?;
            known.with(at, |known, at| {
                member.signals.runs_on(at, forked.thread);
                let Belongs { group, .. } =
                    known.begins(member, Some(self.pid), Some(forked.process));
                let its = (pid, known.birth_of(pid));
                (self.children).with(at, |all, _| all.gets(place, its, at_its_end, group, by))
            });
            return Ok(pid);
        }
        #[cfg(carrick_planted)]
        let mut its_process = None;
        let done = self.family.known.with(at, |known, at| {
            let forked = ready.commit(at, look)?;
            #[cfg(carrick_planted)]
            {
                its_process = Some(forked.process.clone())
            }
            if has_to_begin && !wrong!(TheChildWritesTooLate) {
                forked.thread.post(at, BEGINS)
            }
            member.signals.runs_on(at, forked.thread);
            let Belongs { group, .. } = known.begins(member, Some(self.pid), Some(forked.process));
            let its = (pid, known.birth_of(pid));
            self.children
                .with(at, |all, _| all.gets(place, its, at_its_end, group, by));
            Ok::<_, NotNow>(())
        });
        #[cfg(carrick_planted)]
        if let Some(process) = its_process {
            process.is_counted_too_late(at)
        }
        if done.is_err() && !wrong!(KilledForkKeepsTheNumber) {
            self.forgets(at, pid)
        }
        done.map(|_| pid)
    }
    /// A number and signal-map slot for another thread of this process, and who it is. The latter is for the thread itself. There is no
    /// other way to it, so nobody can make two of them. After an execve(2) only one of the two would know the thread's new number.
    pub(crate) fn expects_a_thread(
        &self,
        at: &mut At<'_, Top>,
        begins: Begins,
    ) -> Result<(Newcomer<S>, Called<S>), NoChild> {
        let place = Vacant::new(at)?;
        let signal_place = signal::ThreadPlace::new(at)?;
        let number = (self.family.known).with(at, |known, _| known.takes_a_number(place));
        let number = number.ok_or(NoChild::NoNumber)?;
        let nth = self.signals.expects_a_thread(at);
        let new = Newcomer {
            number,
            begins,
            signal_place,
            nth,
            end: None,
        };
        Ok((new, Called::new(number, nth)))
    }
    /// The next one gets the number after this, if that is free.
    #[cfg(test)]
    pub(crate) fn gave_out_last(&self, at: &mut At<'_, Top>, number: Pid) {
        (self.family.known).with(at, |known, _| known.last = number)
    }
    /// The rest of what it needs has failed.
    pub(crate) fn never_comes_a_thread(&self, at: &mut At<'_, Top>, new: Newcomer<S>) {
        self.never_came(at, new.number)
    }
    /// The thread is there from now on, and whoever finds its number finds this process. That is one hold of the family's lock
    /// (and `SignalsL` across `commit`), so nobody — not even the new thread itself on another CPU — finds it without its signal state.
    /// If this thread has to go, there never was another one.
    pub(crate) fn has_a_thread(
        &self,
        at: &mut At<'_, Top>,
        maker: Nth,
        ready: SiblingReady<'_, S>,
        new: Newcomer<S>,
    ) -> Result<Tid, Killed> {
        let tid = new.tid();
        let Newcomer {
            number,
            begins,
            signal_place,
            nth,
            end,
        } = new;
        let done = self.family.known.with(at, |known, at| {
            self.signals
                .adds_thread_in(at, signal_place, maker, nth, |at| {
                    let thread = ready.commit(at, |_| Ok::<_, Killed>(()))?;
                    match begins {
                        Begins::AtOnce => {}
                        Begins::WithAnAlert => thread.post(at, BEGINS),
                    }
                    Ok::<_, Killed>(thread)
                })?;
            let its = must(
                known.people.get_mut(&number),
                "a thread begins, and nobody has kept its number",
            );
            its.person = Person::Thread {
                of: self.pid,
                nth,
                robust_list: Word::ZERO,
                end,
            };
            Ok(())
        });
        if done.is_err() {
            self.never_came(at, number)
        }
        done.map(|()| tid)
    }
    /// Sets this thread's robust list head (set_robust_list(2)).
    pub(crate) fn sets_robust_list(&self, at: &mut At<'_, Top>, tid: Tid, to: Word) {
        let key = if wrong!(OneRobustListForAll) {
            self.pid
        } else {
            must(Pid::new(tid.get()), IS_A_NUMBER)
        };
        (self.family.known).with(at, |known, _| {
            if let Some(number) = known.people.get_mut(&key) {
                match &mut number.person {
                    Person::Lives { robust_list, .. } | Person::Thread { robust_list, .. } => {
                        *robust_list = to
                    }
                    Person::Comes | Person::Left { .. } | Person::OnlyAName(_) => {}
                }
            }
        })
    }
    /// Reads a thread's robust list head (get_robust_list(2)) in one hold of the family's lock, checking dumpability if the target
    /// belongs to another process.
    pub(crate) fn robust_list(
        &self,
        at: &mut At<'_, Top>,
        who: Option<Tid>,
        caller: Tid,
    ) -> Result<Word, Errno> {
        let asked = match who {
            Some(who) if !wrong!(EverybodyIsTheCaller) => Some(who),
            _ => None,
        };
        let target = asked.unwrap_or(caller);
        let Some(key) = Pid::new(target.get()) else {
            return Err(Errno::ESRCH);
        };
        (self.family.known).with(at, |known, at| {
            let number = known.people.get(&key).ok_or(Errno::ESRCH)?;
            let (process, about, head) = match &number.person {
                Person::Lives {
                    member,
                    robust_list,
                    ..
                } => (member.pid, &member.about, *robust_list),
                Person::Thread { .. } if wrong!(NobodyHasASecondThread) => {
                    return Err(Errno::ESRCH);
                }
                Person::Thread {
                    of, robust_list, ..
                } => {
                    let owner = known.people.get(of).ok_or(Errno::ESRCH)?;
                    let about = owner.person.about().ok_or(Errno::ESRCH)?;
                    let head = if wrong!(OneRobustListForAll) {
                        match owner.person {
                            Person::Lives { robust_list, .. } => robust_list,
                            Person::Comes
                            | Person::Left { .. }
                            | Person::Thread { .. }
                            | Person::OnlyAName(_) => *robust_list,
                        }
                    } else {
                        *robust_list
                    };
                    (*of, about, head)
                }
                Person::Left {
                    about,
                    #[cfg(carrick_planted)]
                    robust_list,
                    ..
                } => {
                    if wrong!(TheDeadHaveNoLimits) {
                        return Err(Errno::ESRCH);
                    }
                    #[cfg(carrick_planted)]
                    let head = *robust_list;
                    #[cfg(not(carrick_planted))]
                    let head = Word::ZERO;
                    (key, about, head)
                }
                Person::Comes | Person::OnlyAName(_) => return Err(Errno::ESRCH),
            };
            let same_process = process == self.pid && !wrong!(ItsNumberIsAnother);
            if asked.is_some() && !same_process && !about.may_look(at) {
                return Err(Errno::EPERM);
            }
            Ok(head)
        })
    }
    /// Takes this thread's robust list head as it leaves or execs.
    pub(crate) fn take_robust_list<H: Level>(
        &self,
        at: &mut At<'_, H>,
        tid: Tid,
        after: ClearHead,
    ) -> Word {
        let key = if wrong!(OneRobustListForAll) {
            self.pid
        } else {
            must(Pid::new(tid.get()), IS_A_NUMBER)
        };
        (self.family.known).with(at, |known, _| {
            let Some(number) = known.people.get_mut(&key) else {
                return Word::ZERO;
            };
            match &mut number.person {
                Person::Lives { robust_list, .. } | Person::Thread { robust_list, .. } => {
                    match after {
                        ClearHead::Keep => *robust_list,
                        ClearHead::Clear => mem::replace(robust_list, Word::ZERO),
                    }
                }
                Person::Comes | Person::Left { .. } | Person::OnlyAName(_) => Word::ZERO,
            }
        })
    }
    /// The process's own number means this thread from now on, and nobody has the one that it had before. The first one has gone by now, so
    /// nobody else had it. That is what an execve(2) by another thread than the first has to do, all in one hold of the family's lock. The
    /// signals of the thread stay where they are; its robust list moves with it via [`Known::moves_robust_list`].
    ///
    /// Only another thread of this process can get the name. If `its` is any other, nothing changes. The models show that a signal may come
    /// beside it (`tests/model/names.rs`).
    ///
    /// The proof says that the caller is the only thread left, so the first one has gone and nobody else can want the name.
    pub(crate) fn gives_its_name_to(
        &self,
        at: &mut At<'_, Top>,
        _: &Sole,
        its: &Called<S>,
    ) -> Result<(), NotAnother> {
        self.is_the_name_of(at, its)
    }
    /// The same for the models and the tests here, where a thread's end is only what the family and the signals see of it.
    #[cfg(test)]
    pub(crate) fn gives_its_name_unproven(
        &self,
        at: &mut At<'_, Top>,
        its: &Called<S>,
    ) -> Result<(), NotAnother> {
        self.is_the_name_of(at, its)
    }
    fn is_the_name_of(&self, at: &mut At<'_, Top>, its: &Called<S>) -> Result<(), NotAnother> {
        #[cfg(carrick_planted)]
        let place = wrong!(SignalsMoveWithAName).then(|| signal::ThreadPlace::new(at));
        let nth = its.nth;
        let has_forgotten = wrong!(TheNameComesInTwoHolds);
        if has_forgotten {
            let number = its.number();
            drop((self.family.known).with(at, |known, at| known.forgets(at, number)))
        }
        let before = (self.family.known).with(at, |known, at| {
            let number = its.number();
            let person = known.people.get(&number).map(|number| &number.person);
            let is_another = matches!(person, Some(Person::Thread { of, nth: known, .. })
                if *of == self.pid && *known == nth);
            let is_checked = !has_forgotten && !wrong!(AnybodyGetsTheName);
            if !is_another && is_checked {
                return Err(NotAnother);
            }
            let own = known.people.get_mut(&self.pid);
            let Some(own_num) = own else {
                stop("a process that nobody knows has a new name")
            };
            let Person::Lives { main, .. } = &mut own_num.person else {
                stop("a process that nobody knows has a new name")
            };
            if !wrong!(ANameStaysWithTheFirst) {
                *main = nth
            }
            #[cfg(carrick_planted)]
            if let Some(Ok(place)) = place {
                *main = Nth::FIRST;
                self.signals.move_to_the_first(at, nth, place)
            }
            if wrong!(ABirthEndsAtExec) {
                let next_birth = known.alloc_birth();
                let own_num = must(known.people.get_mut(&self.pid), "own number exists");
                own_num.birth = Some(next_birth);
            }
            if !wrong!(AThreadKeepsItsOldNumber) {
                its.has_the_name_of(self.pid)
            }
            known.moves_robust_list(number, self.pid);
            let forgets = !has_forgotten && !wrong!(TheOldNumberStays);
            Ok(forgets.then(|| known.forgets(at, number)))
        });
        before.map(drop)
    }
    /// It's on its way out, and nobody finds it any more. Its signal state goes, so it isn't one of this
    /// process's threads any more. In the same hold its children become the oldest thread's that is left: see [`Children::thread_goes`].
    ///
    /// Its number is free again in the hold of the family's lock in which its signal state goes. So whoever asks for it finds number and thread, or
    /// neither. A thread comes like that too: see [`Member::has_a_thread`]. The first thread's number stays with the process, also if another one has it
    /// by now.
    ///
    /// That is this hold, unless one of its children may want a signal at its end. Then both stay until all of those have it, and go in the hold in
    /// which its row is [done](Member::sorts). So whoever finds the number gone has the signal, as on Linux *(record: `parent_leaves-number`)*.
    ///
    /// `Err` if it hasn't left, because it has children and another row is still being [sorted](Member::sorts). Then it finishes that one
    /// first, and asks again. Threads that are always new and always have children could overtake it again and again. Each of them
    /// has left by then, so somebody always gets on.
    ///
    /// Its `place` in the container goes back in this hold too. So whoever finds the number gone has room for a new thread *(record: `task_limit`)*. If one
    /// of its children wants a signal, the place goes first, and the number only later. Until then the container may have one more than its limit for each
    /// process, and never more: one row is sorted at a time.
    pub(crate) fn thread_goes_with(
        &self,
        at: &mut At<'_, Drain>,
        its: &Called<S>,
        who: Goes,
        place: &mut Option<OneThread<S>>,
    ) -> Result<(), RowOf> {
        let number = its.number();
        let gone = (self.family.known).with(at, |known, at| {
            self.signals
                .hands_over(at, its.nth, |at, oldest| {
                    if wrong!(AThreadKeepsItsChildren) {
                        return Ok(ItsPlace::Goes);
                    }
                    let mut goes = Ok(ItsPlace::Goes);
                    let leaves = |all: &mut Children<S>| {
                        goes = all.thread_goes((its.nth, number), oldest, who)
                    };
                    (self.children).pulse(at, leaves, Children::all_is_told);
                    goes
                })
                .inspect(|its_place| {
                    let stays = match its_place {
                        ItsPlace::Goes => false,
                        ItsPlace::Stays => wrong!(AThreadThatTellsKeepsItsPlace),
                    };
                    if !stays && !wrong!(AThreadsPlaceOutlivesItsNumber) {
                        drop(place.take())
                    }
                })
                .inspect_err(|_| {
                    if wrong!(AThreadWithoutAPlaceIsStillThere) {
                        drop(place.take())
                    }
                })
                .map(|its_place| match its_place {
                    ItsPlace::Goes => self.goes_with_its_number(known, at, (its.nth, number)),
                    ItsPlace::Stays => None,
                })
        })?;
        drop(gone);
        Ok(())
    }
    /// The same for one that no container counts.
    #[cfg(test)]
    pub(crate) fn thread_goes(
        &self,
        at: &mut At<'_, Drain>,
        its: &Called<S>,
        who: Goes,
    ) -> Result<(), RowOf> {
        self.thread_goes_with(at, its, who, &mut None)
    }
    /// The last of a thread: its signal state and its number, in one hold of the family's lock. Whoever has that drops what comes back afterwards.
    fn goes_with_its_number(
        &self,
        known: &mut Known<S>,
        at: &mut At<'_, FamilyL>,
        (nth, number): (Nth, Pid),
    ) -> Option<Person<S>> {
        let numbered = if number == self.pid {
            Numbered::AsItsProcess
        } else {
            Numbered::ByItself
        };
        self.signals.thread_goes(at, nth, numbered);
        let stays = wrong!(AThreadsNumberStaysTaken);
        let is_its_own = known.leaves_with(number, self.pid, nth);
        let is_free = is_its_own && !stays && !wrong!(ANumberOutlivesItsThread);
        is_free.then(|| known.forgets(at, number)).flatten()
    }
    /// Sorts some of the children in this row into the oldest thread's, and tells those of them that want a signal then. This is one hold.
    /// Returns whether the row is done, whoever has done it. If not, the caller has to pause before the next one. Nobody can see how far it
    /// is: no wait gets another answer by it.
    ///
    /// If the thread of this row is [still there](Left::still_there), it goes in the hold in which the row is done, whoever does that. It does nothing
    /// more itself then, but to find out that this is so.
    ///
    /// It needs the family's lock only if somebody may want a signal, or for that. All who get one in this hold share its [`signal::Budget`]. It ends with
    /// the first whose signal isn't finished. That one is finished here, before anybody goes on, whoever's row this is.
    #[must_use = "until this says so, it still has some"]
    pub(crate) fn sorts(&self, at: &mut At<'_, Drain>, row: RowOf) -> bool {
        let quietly = |all: &mut Children<S>, _: &mut At<'_, _>| {
            let is_quiet = all.nobody_hears_of(row) && !all.is_still_there(row);
            is_quiet.then(|| all.sorts(row))
        };
        if let Some(is_done) = self.children.with(at, quietly) {
            return is_done;
        }
        let mut heard = Heard::NOTHING;
        let (is_done, gone) = (self.family.known).with(at, |known, at| {
            let mut budget = signal::Budget::of_one_hold();
            for _ in 0..AT_ONCE {
                match self.children.with(at, |all, _| all.sorts_one(row)) {
                    Sorted::All(goes) => {
                        let gone = goes.and_then(|who| self.goes_with_its_number(known, at, who));
                        return (true, gone);
                    }
                    Sorted::One(None) => {}
                    Sorted::One(Some(child)) => {
                        if wrong!(EachHasItsOwnBudget) {
                            budget = signal::Budget::of_one_hold()
                        }
                        let does = (&mut budget, &mut heard);
                        known.hears_of_its_parents_end(at, child, self.pid, does);
                        if !heard.is_nothing() {
                            return (false, None);
                        }
                    }
                }
            }
            (false, None)
        });
        drop(gone);
        heard.finishes(
            at,
            &mut signal::Budget::of_one_hold(),
            signal::goes_on_at_once,
        );
        is_done
    }
    /// All that a thread does with its children when it leaves, and nothing in between (used by the loom model).
    #[cfg(test)]
    pub(crate) fn thread_goes_alone(&self, at: &mut At<'_, Drain>, its: &Called<S>) {
        self.thread_goes_with_its_place(at, its, None)
    }
    /// The same for one that its container counts.
    #[cfg(test)]
    pub(crate) fn thread_goes_with_its_place(
        &self,
        at: &mut At<'_, Drain>,
        its: &Called<S>,
        mut place: Option<OneThread<S>>,
    ) {
        let counts = place.is_some();
        self.takes_no_more(at, its.nth);
        while let Err(row) = self.thread_goes_with(at, its, Goes::ItAlone, &mut place) {
            assert_eq!(
                place.is_some(),
                counts,
                "a thread is still there, and has no place"
            );
            while !self.sorts(at, row) {}
        }
        while !self.sorts(at, its.row()) {}
        self.forgets_its_number_late(at, its)
    }
    /// The planted mistake [`ANumberOutlivesItsThread`]: the thread has gone, its children have got another parent, and only now does its number go.
    /// Without that mistake it does nothing.
    pub(crate) fn forgets_its_number_late(&self, at: &mut At<'_, Drain>, its: &Called<S>) {
        let number = its.number();
        if wrong!(ANumberOutlivesItsThread) && number != self.pid {
            drop((self.family.known).with(at, |known, at| known.forgets(at, number)))
        }
    }
    /// Whether this number names somebody, and whether that thread is there, in one hold (used by the loom model).
    #[cfg(test)]
    pub(crate) fn finds_it_both_ways(&self, at: &mut At<'_, Top>, who: Tid) -> [bool; 2] {
        (self.family.known).with(at, |known, at| {
            let nth = known.find(who).and_then(|found| found.nth);
            let is_there = nth.is_some_and(|nth| self.signals.has_an_entry(at, nth));
            [nth.is_some(), is_there]
        })
    }
    /// The process has ended, and all its files are closed. Its children get another parent, and its own parent hears of it.
    ///
    /// This is one hold of the family's lock, which moves only so many children. Returns whether it has left. If not, the caller
    /// has to [pause](carrick_kernel::LastOut::pauses) before the next one.
    ///
    /// The first hold takes its place in the container. That goes back once somebody has waited for it, or once nobody ever will.
    #[must_use = "until this says so, it hasn't left"]
    pub(crate) fn leaves_with(
        &self,
        at: &mut At<'_, Drain>,
        how: Status,
        place: &mut Option<OneThread<S>>,
    ) -> bool {
        let known = &self.family.known;
        if wrong!(AnEndIsSeenTooEarly) {
            known.with(at, |_, at| self.about.end.comes_to(at, Stage::ENDED))
        }
        let mut hold = known.with(at, |known, at| {
            known.keeps_the_place(self, place);
            known.leaves(at, self, how)
        });
        hold.finish(at, signal::goes_on_at_once);
        hold.is_done
    }
    /// The same for one that no container counts.
    #[cfg(test)]
    pub(crate) fn leaves(&self, at: &mut At<'_, Drain>, how: Status) -> bool {
        self.leaves_with(at, how, &mut None)
    }
    /// Whether orphans from below come here from now on: PR_SET_CHILD_SUBREAPER(2const).
    pub(crate) fn gets_orphans(&self, at: &mut At<'_, Top>, orphans: Orphans) {
        self.says(at, Says::Orphans(orphans))
    }
    /// This thread wants its process to get this signal when its parent ends: PR_SET_PDEATHSIG(2const). That is the end of the thread that has
    /// this process as its child by then, whoever has made it *(record: `parent_leaves`)*. If it has ended already, nobody sends one.
    pub(crate) fn hears_of_its_parent(
        &self,
        at: &mut At<'_, Top>,
        by: Nth,
        signal: AtItsParentsEnd,
    ) {
        self.says(at, Says::ItsParent(by, signal))
    }
    /// It says something about itself that counts when somebody ends.
    ///
    /// On real Linux whoever ends leaves its children in one step. Here it may be in the middle of that. It goes by who wanted them at first,
    /// also if it's still looking for that one, and some of them may have had their signal. So this helps it to its end, and comes after it.
    fn says(&self, at: &mut At<'_, Top>, what: Says) {
        let halfway = match what {
            Says::Orphans(_) => wrong!(WantsOrphansHalfway),
            Says::ItsParent(..) => wrong!(WantsASignalHalfway),
        };
        self.helps_until(at, |known, at| {
            let looks = |leaving: &Leaving<S>| matches!(leaving.heir, Heir::IsAbove(_));
            let leaving = known.leaving.as_ref();
            let leaving = leaving.filter(|leaving| !(looks(leaving) && wrong!(AWishBesideALook)));
            if leaving.is_some() && !halfway {
                return None;
            }
            match what {
                Says::Orphans(now) => {
                    let before = self.about.sets_orphans(at, now);
                    known.hears_a_wish(self.pid, before, now)
                }
                Says::ItsParent(by, signal) => {
                    self.signals.wants_at_its_parents_end(at, by, signal);
                    let parent = known.stands_with(self.pid).filter(|_| signal.0.is_some());
                    if let Some(parent) = parent
                        && !wrong!(ItsParentIsntToldOfAWish)
                    {
                        (parent.children).with(at, |all, _| all.one_may_want(self.pid))
                    }
                }
            }
            Some(())
        })
    }
    /// For somebody who goes to another group or session. Whoever is just leaving leaves first, as with [`says`](Self::says).
    ///
    /// Its children go to their heir one hold after the other, and the last one of a group says that somebody has to look whether anything still ties
    /// that. If this one went away in between, nobody would say so, and a member that stands would stand for ever.
    fn beside_no_end<T>(
        &self,
        at: &mut At<'_, Top>,
        moves: impl FnOnce(&mut Known<S>, &mut At<'_, FamilyL>) -> T,
    ) -> T {
        let mut moves = Some(moves);
        self.helps_until(at, |known, at| {
            if known.leaving.is_some() && !wrong!(AMoveOvertakesAnEnd) {
                return None;
            }
            let moves = must(moves.take(), "one answer is enough");
            Some(moves(known, at))
        })
    }
    /// Whoever is just leaving has left after this. It does nothing for those who begin later.
    // It's rare, and what a hold has left to do is big. So it isn't on the stack of each wait.
    #[cold]
    #[inline(never)]
    fn helps_whoever_leaves(&self, at: &mut At<'_, Top>) {
        let mut whom = None;
        self.helps_until(at, |known, _| {
            let has_helped = whom.is_some();
            let its = known.leaving.as_ref().map(|leaving| leaving.who.pid);
            let is_over = its.is_none_or(|its| *whom.get_or_insert(its) != its);
            (is_over || has_helped && wrong!(AWaitHelpsOnce)).then_some(())
        })
    }
    /// What a wait hears that begins now.
    ///
    /// If a child has stopped or goes on, only this tells of it, whoever waits and whenever it happened. The news may be old, so the child's process is
    /// asked in this same hold whether it still goes on. If not, nobody hears of it any more. One child in each hold: there may be thousands.
    fn hears_now(&self, at: &mut At<'_, FamilyL>, known: &Known<S>, wants: &Wants<Means>) -> Now {
        let pid = match self.children.with(at, |all, _| all.answers(wants)) {
            Answer::Says(got) => return Now::Says(got),
            Answer::Sleeps => return Now::Sleeps,
            Answer::HasNews(pid) => pid,
        };
        let goes_on = known.still_goes_on(at, pid);
        let goes_on = goes_on.or_else(|| wrong!(OldNewsOutlivesAKill).then(GoesOn::by_mistake));
        // Nobody else takes or writes such news, because that needs the family's lock.
        (self.children).with(at, |all, _| match goes_on {
            Some(goes_on) => Now::Says(all.takes_news(pid, wants, &goes_on)),
            None => {
                all.news_is_over(pid);
                Now::LooksAgain
            }
        })
    }
    /// Waits for a child, as `wants` has it. If one has ended, it is gone after this, unless somebody only looks.
    ///
    /// "Nobody" and "not yet" are only said in a hold of the family's lock. A process that ends tells its own parent and the one
    /// that gets its children, one after the other in one such hold. Whoever has heard of it from the first of the two finds it
    /// true at the other one as well, as on real Linux.
    ///
    /// Whoever has heard of an end from an orphan's signal has to find it true too, and that comes before the two are told. So if such an end
    /// is just going on, this helps it once, and looks again.
    pub(crate) fn waits<W: Into<OfWhom>>(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        wants: Wants<W>,
    ) -> Result<Got, Ended> {
        let Wants { whom, how, by } = wants;
        let own = || (self.family.known).with(at, |known, _| self.group_now(known));
        let whom = Means::of(whom.into(), own);
        let wants = Wants { whom, how, by };
        let mut has_helped = wrong!(AWaitSeesHalfAnEnd);
        let got = loop {
            let begins = |all: &mut Children<S>, _: &mut At<'_, _>| all.can_sleep(&wants);
            // A signal ends this. Whoever makes the call asks once more then, as one that begins now: Linux says "nobody" before EINTR.
            let until = signal::until_a_signal();
            if let Ok(handed) = (self.children).wait_unless(at, me, wants, until, begins)
                && let Handed::Its(got) = handed?
            {
                break got;
            }
            let known = &self.family.known;
            #[cfg(carrick_planted)]
            if wrong!(AnswersBesideTheFamily)
                && let Answer::Says(got) = self.children.with(at, |all, _| all.answers(&wants))
            {
                break got;
            }
            let (answer, half) = known.with(at, |known, at| {
                let half = known.knows_of_half_an_end(self.pid);
                (self.hears_now(at, known, &wants), half)
            });
            match answer {
                Now::Says(Got::NotYet | Got::Nobody) if half && !has_helped => {
                    has_helped = true;
                    self.helps_whoever_leaves(at)
                }
                Now::Says(got) => break got,
                Now::Sleeps | Now::LooksAgain => {}
            }
        };
        // Whoever only stopped or goes on is still there.
        if let Got::Child(pid, did, _) = got
            && (matches!(did, ChildDid::Ended(_)) || wrong!(WhoeverStopsIsForgotten))
            && !how.only_looks()
            && !wrong!(NumberStaysTaken)
        {
            #[cfg(carrick_planted)]
            if wrong!(ItHasGoneTooEarly) {
                self.family.known.with(at, |known, at| {
                    let person = known.people.get(&pid).map(|number| &number.person);
                    if let Some(about) = person.and_then(Person::about) {
                        about.end.comes_to(at, Stage::GONE)
                    }
                })
            }
            self.forgets(at, pid)
        }
        Ok(got)
    }
    /// Its last thread says what the process has used itself, before it [`leaves`](Member::leaves).
    pub(crate) fn has_used(&self, at: &mut At<'_, Drain>, its: Spent) {
        self.children.with(at, |all, _| all.its = its)
    }
    /// What those have used that it has waited for.
    pub(crate) fn waited_for(&self, at: &mut At<'_, Top>) -> Spent {
        self.children.with(at, |all, _| all.waited_for)
    }
    /// The family (PID namespace) this process belongs to.
    pub(crate) fn family(&self) -> Ref<Family<S>> {
        self.family.clone()
    }
    /// Whether this process belongs to `other` (same PID namespace).
    pub(crate) fn same_family(&self, other: &Family<S>) -> bool {
        core::ptr::eq(&*self.family, other)
    }
    /// Planted mistake `ABirthEndsAtExec`: replaces this process's birth on same-thread `execve`.
    pub(crate) fn bump_birth_for_planted(&self, at: &mut At<'_, Top>) {
        if wrong!(ABirthEndsAtExec) {
            (self.family.known).with(at, |known, _| {
                let next = known.alloc_birth();
                if let Some(num) = known.people.get_mut(&self.pid) {
                    num.birth = Some(next);
                }
            });
        }
    }
    /// The number is free again.
    fn forgets(&self, at: &mut At<'_, Top>, pid: Pid) {
        drop((self.family.known).with(at, |known, at| known.forgets(at, pid)))
    }
}

/// A process's own children, until it has waited for them.
struct Children<S: Sys> {
    all: Map<Pid, Child, S>,
    /// The same ones, each in two places: among all of them, and among those of its group. So nobody looks at all of them to find
    /// the one whose turn it is.
    row: Map<Stand, Pid, S>,
    /// The oldest of this process's threads. What another one leaves behind is this one's. [`Member::thread_goes`] says who that is, in the hold in
    /// which the last one leaves.
    oldest: Nth,
    /// This thread has left, and some of its children haven't been [sorted](Children::sorts) yet. They are the oldest thread's all the same.
    left: Option<Left>,
    /// How many of them [may want](Child::may_want) a signal when a thread leaves. As long as nobody does, no end of a thread looks for them.
    ///
    /// Bare: a count of children.
    may_want: usize,
    /// How many of them have done something that nobody has asked for yet. No look goes to a row in which nobody stands.
    did: Did,
    /// Whoever comes next to the end of the row gets this.
    next: Turn,
    /// Whoever came last to its front has this.
    front: Turn,
    /// The program that this process runs now.
    program: Program,
    /// Another parent is just leaving it these. Until it has left, they are here for nobody.
    coming: Option<Coming>,
    /// Only for a hold of the gate that has something to tell. In all others nobody asks the sleepers anything.
    news: News,
    /// All that those have used that this parent has waited for, with what they had waited for themselves: getrusage(2), RUSAGE_CHILDREN.
    waited_for: Spent,
    /// What this process has used itself. Its last thread says so, before it leaves its family.
    its: Spent,
}
/// Who has the children of a process that has just ended, as its parent sees it.
#[derive(Clone, Copy)]
enum TheOrphans {
    /// That parent, from now on. One of them may have ended before, and it hears of that too.
    AreItsOwnNow(Option<Sender>),
    GoToOthers,
}
/// What its parent finds of it.
#[derive(Clone, Copy, Debug)]
struct Over {
    how: Status,
    /// What it has used, and what those had used that it had waited for.
    spent: Spent,
}
/// What those hear who sleep in a wait for a child. All of them are asked in one hold of the gate. So each is asked only about this, and
/// that takes no longer if the process has more children (#5333).
struct News {
    /// This child has ended, stands still, or goes on.
    child: Option<OfAChild>,
    /// These have just come from another parent, and some of them may have ended before that.
    came_in: Option<Coming>,
    /// The oldest thread has got children from one that has gone, and some have ended. Only that thread itself may wait for one of these,
    /// with `__WNOTHREAD`: everybody else has seen them before.
    is_the_oldest_ones: bool,
    living: Living,
    /// Whether any of those who came in had ended: among all, and in the group of the child that has ended.
    dead_came: [OnceCell<bool>; 2],
    /// None of these is left there. Once that is so, it stays so for the whole hold.
    no_dead_left: [Cell<bool>; 2],
    /// What the one who was asked last hears, if anything. If it's its turn then, it gets just that, and nobody looks twice.
    has_said: Cell<Option<Hears>>,
    /// Whether any of those who came in stands, or has gone on: for each of the two, among all, and in the group of the child that has ended.
    /// Nobody takes such news in this hold, so the first sleeper that wants to know looks, and the others needn't.
    news_came: [[OnceCell<bool>; 2]; 2],
    /// It isn't news, and outlives it: see [`all_is_told`](Children::all_is_told). It's here because there is room for it, so that a planted
    /// build's [`Member`] fits into the same block as any other's.
    #[cfg(carrick_planted)]
    planted: planted::Unseen,
}
/// What a sleeper hears.
#[derive(Clone, Copy)]
enum Hears {
    /// This one has ended.
    This(Pid),
    /// One that it means has stopped, or goes on. Which one, it finds itself: [`Handed::LooksItself`].
    ThereIsNews,
    Nobody,
}
/// Whoever sleeps in a wait looks again if it means this one, and with `__WNOTHREAD` only if it's one of its thread's *(record:
/// `wait4_threads-sleeps`)*. What sort of child it is doesn't count (Linux 6.12, x86-64).
#[derive(Clone, Copy)]
struct OfAChild {
    pid: Pid,
    child: Child,
    /// Nobody has waited for it yet, and somebody has to.
    is_there: bool,
    /// It has just ended. If not, it lives, or it has only come to this group, and nobody hears that there is none.
    has_ended: bool,
}
/// Whether there is a living child at all, and in the group of the one that has ended: first an ordinary one, and then a "clone" child.
/// The first sleeper that wants to know looks, and the others needn't: nobody ends or comes while they are asked.
type Living = [[OnceCell<bool>; 2]; 2];
/// Children that are still their first parent's: see [`Leaving`].
#[derive(Clone, Copy)]
struct Coming {
    from: Pid,
    /// They take as many batches as their first parent had, one behind the other.
    begins: Batch,
    ends: Batch,
}
impl Coming {
    fn has(self, turn: Turn) -> bool {
        (self.begins..self.ends).contains(&turn.batch)
    }
}
/// What remains of a child that has ended, until its parent has waited for it: sigaction(2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Remains {
    Status,
    /// Its parent ignores SIGCHLD, or has `SA_NOCLDWAIT` with it. That counts only for children that send SIGCHLD (#4694).
    Nothing,
}
/// How many programs a process ran before this one, since its fork.
///
/// Each child remembers under which one it came. So whether it's older than an execve stays true wherever it stands in the row.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Program(u64);
impl Program {
    const FIRST: Program = Program(0);
    fn next(self) -> Program {
        Program(must(self.0.checked_add(1), "2^64 programs"))
    }
}
/// Where a child stands among its parent's: in the order in which they came.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Turn {
    batch: Batch,
    /// Whoever comes to the end of the row gets one more than the last, from 0 on, and whoever comes to its front one less than the first,
    /// from -1 on. An orphan keeps the one that it had with its first parent.
    ///
    /// If a thread leaves, its row gets one such place among the oldest one's, for all of its children.
    ///
    /// Bare: a place in a row.
    place: i64,
    /// Then this is the child's old place, in the row that it comes from. 0 for all others.
    ///
    /// Bare: a place in a row.
    within: i64,
}
/// The children that this thread has made, and that haven't been [sorted](Children::sorts) into the oldest one's row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct RowOf(Nth);
/// A thread that has left, and where its row comes among the oldest thread's children. That is settled when it leaves, and not when its
/// children are sorted.
#[derive(Clone, Copy)]
struct Left {
    row: RowOf,
    comes_to: Turn,
    who: Goes,
    /// If it was the oldest one, it had others besides, which stay where they are. These haven't heard of it yet.
    had: Option<Had>,
    /// Its number, if one of its children may want to hear of its end. So long it can still be found: see [`Member::thread_goes`].
    still_there: Option<Pid>,
}
/// The children that the oldest thread had when it left, from `next` on, in the order of their turns.
///
/// Whatever becomes of one of them meanwhile, it keeps its turn. So whoever goes by that meets each of them once, also one that ends or that
/// becomes another program, and stands elsewhere from then on.
#[derive(Clone, Copy)]
struct Had {
    next: Turn,
    /// Whoever comes to the row after this thread has left has a later turn, or this one.
    end: Turn,
    /// The mistake to guard against: first all of one sort, and then all of the other.
    #[cfg(carrick_planted)]
    sort: Sort,
}
/// What [`Children::sorts_one`] has done.
enum Sorted {
    /// This row is done. If its thread was [still there](Left::still_there), this is that one and its number, and now both have to go.
    All(Option<(Nth, Pid)>),
    /// It has come to one child, and this is it if it may want a signal.
    One(Option<Pid>),
}
impl Left {
    /// Where one of these comes. They keep their order.
    fn turn_of(self, old: Turn) -> Turn {
        Turn {
            within: old.place,
            ..self.comes_to
        }
    }
}
/// Whoever wants orphans gets all of one parent's at once, and so does the first process. So its children stand in batches: its own, then
/// the orphans of one parent, then its own again, and so on. Those of a parent that had several batches itself keep them: they come
/// behind each other, in the same order. Nobody else has more than the first batch.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Batch(u64);
impl Batch {
    const FIRST: Batch = Batch(0);
    fn next(self) -> Batch {
        Batch(must(self.0.checked_add(1), FULL))
    }
    /// Where this batch of another parent's comes, if that one's first comes to `begins`.
    fn behind(self, begins: Batch) -> Batch {
        Batch(must(begins.0.checked_add(self.0), FULL))
    }
    /// And back.
    fn before(self, begins: Batch) -> Batch {
        Batch(must(self.0.checked_sub(begins.0), "it's one of these"))
    }
}
const FULL: &str = "2^64 parents";
impl Turn {
    /// Nobody in this batch stands before this.
    const fn first_in(batch: Batch) -> Turn {
        Turn {
            batch,
            place: i64::MIN,
            within: i64::MIN,
        }
    }
    const FIRST: Turn = Turn::first_in(Batch::FIRST);
    /// Nobody stands between the two.
    fn behind(self) -> Turn {
        Turn {
            within: must(self.within.checked_add(1), "2^63 children"),
            ..self
        }
    }
    /// What the first child of all gets.
    const BEGIN: Turn = Turn {
        batch: Batch::FIRST,
        place: 0,
        within: 0,
    };
}
/// In which row of its parent's children one stands. [`Children::whose`] says from this whose child it is, and nobody else may ask it for that. Only a
/// wait with `__WNOTHREAD` minds that, and the order in which a wait looks: see [`Children::first`].
///
/// If a thread leaves, its children are [sorted](Children::sorts) into the oldest one's row. Each child changes this once at most, so one thread's end
/// costs no more than what that thread has made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Of {
    /// The oldest thread's, whichever that is by now. It has made it as such, or has it from another thread, or it's an orphan.
    Oldest,
    /// The one of the thread that has made it and wasn't the oldest then.
    Thread(Nth),
}
#[derive(Clone, Copy)]
struct Child {
    of: Of,
    turn: Turn,
    birth: Birth,
    /// Its parent ran this when it came. An orphan has sent SIGCHLD since it became one, so there nobody asks.
    under: Program,
    life: Life,
    /// The signal that its parent gets when it ends.
    at_its_end: Option<Signal>,
    /// The same as in [`Belongs`]. A wait looks only at what is in its own gate, so it's here too.
    group: Group,
    /// It has become another program since its fork.
    is_another: bool,
    /// One of its threads has asked for a signal at its parent's end. This stays so if that has thought better of it, or has left: the child's
    /// own threads say what it wants.
    may_want: bool,
}
#[derive(Clone, Copy, Debug)]
enum Life {
    Lives,
    /// It lives, and nobody has asked yet for the last thing that it did. By this signal it stands still. It may do so in [`Life::Lives`] too: then
    /// somebody has heard of it.
    Stands(Signal),
    /// Or it goes on.
    WentOn,
    Over(Over),
    /// Somebody has got it in this hold. It came in together with others, and whoever hasn't been asked yet has to know that it was there.
    Taken,
}
/// Where a child stands in its parent's row. Those that have ended stand apart from the others, and those that a plain wait
/// doesn't see apart from those that it does. So a wait finds the one that it takes without looking at any other. Among those of one thread
/// it takes the one that came first, whichever ended first, as on real Linux (#4694).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Stand {
    /// `None` is the row of all children.
    group: Option<Group>,
    half: Half,
    sort: Sort,
    of: Of,
    turn: Turn,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Half {
    Over,
    /// These live, and a wait may ask for what they did: `WUNTRACED`.
    Stands,
    /// The same with `WCONTINUED`.
    WentOn,
    Living,
    Taken,
}
impl Half {
    /// Their parent may hear of them.
    const OF_THOSE_WHO_DID: [Half; 3] = [Half::Over, Half::Stands, Half::WentOn];
    /// All those who live.
    const ALIVE: [Half; 3] = [Half::Living, Half::Stands, Half::WentOn];
    /// As long as none of them has news.
    const WITHOUT_NEWS: [Half; 1] = [Half::Living];
}
/// How many children stand in each half of the row of whom a wait may hear.
struct Did {
    /// Bare: a count of children.
    over: usize,
    /// Bare: a count of children.
    stand: usize,
    /// Bare: a count of children.
    went_on: usize,
}
impl Did {
    const NOTHING: Did = Did {
        over: 0,
        stand: 0,
        went_on: 0,
    };
    /// Bare: a count of children.
    fn of(&mut self, half: Half) -> Option<&mut usize> {
        match half {
            Half::Over => Some(&mut self.over),
            Half::Stands => Some(&mut self.stand),
            Half::WentOn => Some(&mut self.went_on),
            Half::Living | Half::Taken => None,
        }
    }
    fn has(&self, half: Half) -> bool {
        let so_many = match half {
            Half::Over => self.over,
            Half::Stands => self.stand,
            Half::WentOn => self.went_on,
            Half::Living | Half::Taken => 0,
        };
        so_many != 0
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sort {
    /// It sends SIGCHLD when it ends.
    Ordinary,
    /// It sends another signal, or none: wait(2) calls it a "clone" child.
    Clone,
}
impl Child {
    fn stands(&self) -> [Stand; 2] {
        let half = match self.life {
            Life::Over(_) => Half::Over,
            Life::Stands(_) => Half::Stands,
            Life::WentOn => Half::WentOn,
            Life::Lives => Half::Living,
            Life::Taken => Half::Taken,
        };
        [None, Some(self.group)].map(|group| Stand {
            group,
            half,
            sort: self.sort(),
            of: self.of,
            turn: self.turn,
        })
    }
    fn has_news(&self) -> bool {
        matches!(self.life, Life::Stands(_) | Life::WentOn)
    }
    fn sort(&self) -> Sort {
        match self.at_its_end {
            Some(Signal::SIGCHLD) => Sort::Ordinary,
            _ => Sort::Clone,
        }
    }
    /// Whether this wait sees such children.
    fn is_seen(&self, wants: &Wants<Means>) -> bool {
        match wants.how.sees() {
            Sees::Ordinary => self.sort() == Sort::Ordinary,
            Sees::Clones => self.sort() == Sort::Clone || wrong!(ClonesAreAll),
            Sees::All => true,
        }
    }
    /// An orphan is an ordinary child of its new parent, whatever its first one asked for (#4694).
    fn of_another(mut self) -> Child {
        self.of = Of::Oldest;
        if wrong!(AnOrphanIsTheOldProgram) {
            self.is_another = false
        }
        if wrong!(AnOrphanKeepsItsSignal) {
            return self;
        }
        Child {
            at_its_end: Some(Signal::SIGCHLD),
            ..self
        }
    }
}
/// Room for a child wherever its parent will look. It goes with the child to another parent.
struct Place<S: Sys> {
    number: Vacant<Pid, Child, S>,
    stands: [Vacant<Stand, Pid, S>; 2],
}
impl<S: Sys> Place<S> {
    fn new(at: &mut At<'_, Top>) -> Result<Self, TakeError> {
        Ok(Place {
            number: Vacant::new(at)?,
            stands: [Vacant::new(at)?, Vacant::new(at)?],
        })
    }
}
/// Whom a parent waits for, and how.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Wants<W = Whom> {
    pub(crate) whom: W,
    pub(crate) how: WaitOptions,
    /// The thread that waits.
    pub(crate) by: Nth,
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Got {
    /// What it did. If it has ended, there is also what it has used, together with those that it had waited for.
    Child(Pid, ChildDid, Spent),
    /// There are some, and none has done what this waits for. Only whoever doesn't want to wait hears that.
    NotYet,
    /// No child of its could ever be the one.
    Nobody,
}
/// What a sleeper gets.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Handed {
    Its(Got),
    /// One of its children has stopped, or goes on. It's told of that only once it has looked itself: [`Member::hears_now`].
    LooksItself,
}
/// What the children say to a wait that begins now.
enum Answer {
    Says(Got),
    Sleeps,
    /// This one has stopped or goes on, and somebody has to ask first whether its process still does.
    HasNews(Pid),
}
/// The same, once somebody has asked.
enum Now {
    Says(Got),
    Sleeps,
    /// There was old news of a child that has been killed. Nobody hears of that any more.
    LooksAgain,
}
impl<S: Sys> Children<S> {
    const fn new() -> Self {
        Children {
            all: Map::new(),
            row: Map::new(),
            oldest: Nth::FIRST,
            left: None,
            may_want: 0,
            did: Did::NOTHING,
            next: Turn::BEGIN,
            front: Turn::BEGIN,
            program: Program::FIRST,
            coming: None,
            news: News::nothing(),
            waited_for: Spent::NOTHING,
            its: Spent::NOTHING,
        }
    }
    /// Another parent is leaving, and this child was its. All of them keep their turns, among themselves. `from` is that parent, and the
    /// last batch that it has. Whoever comes here in the ordinary way meanwhile still comes before them.
    fn gets_an_orphan(
        &mut self,
        place: Place<S>,
        pid: Pid,
        child: Child,
        (from, last): (Pid, Batch),
    ) {
        let begins = self.next.batch.next();
        let ends = last.behind(begins).next();
        self.coming = Some(Coming { from, begins, ends });
        let batch = if wrong!(AllOrphansAreOneBatch) {
            begins
        } else {
            child.turn.batch.behind(begins)
        };
        let turn = Turn {
            batch,
            ..child.turn
        };
        let life = if child.has_news() && wrong!(AnOrphansStopIsForgotten) {
            Life::Lives
        } else {
            child.life
        };
        self.puts(
            place,
            pid,
            Child {
                turn,
                life,
                ..child
            }
            .of_another(),
        )
    }
    /// Their first parent has left.
    fn orphans_are_here(&mut self) {
        if let Some(orphans) = self.coming.take() {
            self.next.batch = orphans.ends;
            self.news.came_in = Some(orphans).filter(|_| !wrong!(ADeadOrphanComesUnheard))
        }
    }
    fn all_is_told(&mut self) {
        if self.news.came_in.is_some() {
            while let Some((_, &pid)) = self.begins_with(None, Half::Taken) {
                drop(self.loses(pid))
            }
        }
        #[cfg(carrick_planted)]
        let planted = mem::replace(&mut self.news.planted, planted::Unseen::new());
        self.news = News::nothing();
        #[cfg(carrick_planted)]
        {
            self.news.planted = planted
        }
    }
    /// The first of these orphans that has ended, or of those among them that are in this group.
    fn dead_one_of(&self, orphans: Coming, group: Option<Group>) -> Option<Pid> {
        self.one_of(orphans, group, Half::Over)
    }
    fn one_of(&self, orphans: Coming, group: Option<Group>, half: Half) -> Option<Pid> {
        let begin = Stand {
            group,
            half,
            sort: Sort::Ordinary,
            of: Of::Oldest,
            turn: Turn::first_in(orphans.begins),
        };
        let (&stand, &pid) = self.row.starting_at(&begin)?;
        let end = Stand {
            turn: Turn::first_in(orphans.ends),
            ..begin
        };
        (stand < end).then_some(pid)
    }
    /// What a SIGCHLD about this one says, if it has ended.
    fn news_of(&self, pid: Pid) -> Option<Sender> {
        match self.all.get(&pid)?.life {
            Life::Over(over) => Some(Sender::AChild {
                child: pid,
                did: over.how.into(),
            }),
            Life::Lives | Life::Stands(_) | Life::WentOn | Life::Taken => None,
        }
    }
    /// The same about the first of those that have ended.
    fn news_of_the_first(&self) -> Option<Sender> {
        let (_, &pid) = self.begins_with(None, Half::Over)?;
        self.news_of(pid)
    }
    /// One that is still coming and has ended goes back, if there is one. It keeps its turn there.
    fn gives_a_dead_one_back(&mut self) -> Option<(Pid, Place<S>, Child)> {
        let orphans = self.coming?;
        let pid = self.dead_one_of(orphans, None)?;
        let (place, child) = self.loses(pid)?;
        let turn = Turn {
            batch: child.turn.batch.before(orphans.begins),
            ..child.turn
        };
        Some((pid, place, Child { turn, ..child }))
    }
    /// Whose child it still is, if not yet this one's.
    fn still_of(&self, pid: Pid) -> Option<Pid> {
        let its = self.all.get(&pid)?.turn;
        let orphans = self.coming.filter(|orphans| orphans.has(its))?;
        Some(orphans.from)
    }
    /// Whether it's here for anybody who asks.
    fn is_here(&self, turn: Turn) -> bool {
        let is_coming = (self.coming).is_some_and(|orphans| orphans.has(turn));
        !is_coming || wrong!(OrphansComeBeforeTheirParentGoes)
    }
    fn is_empty(&self) -> bool {
        self.all.starting_at(&Pid::FIRST).is_none()
    }
    /// The end of the row.
    fn next_turn(&mut self) -> Turn {
        let turn = self.next;
        self.next.place = must(turn.place.checked_add(1), "2^63 children");
        match self.coming {
            Some(orphans) if wrong!(AForkMeanwhileComesLast) => Turn {
                batch: orphans.ends,
                ..turn
            },
            _ => turn,
        }
    }
    /// The front of the row.
    fn front_turn(&mut self) -> Turn {
        self.front.place = must(self.front.place.checked_sub(1), "2^63 children");
        self.front
    }
    /// It is new, and comes to the end of the row.
    fn gets(
        &mut self,
        place: Place<S>,
        (pid, birth): (Pid, Birth),
        at_its_end: Option<Signal>,
        group: Group,
        by: Nth,
    ) {
        let of = if by == self.oldest || wrong!(EveryChildIsTheFirstThreads) {
            Of::Oldest
        } else {
            Of::Thread(by)
        };
        let child = Child {
            of,
            turn: self.next_turn(),
            birth,
            under: self.program,
            life: Life::Lives,
            at_its_end,
            group,
            is_another: false,
            may_want: false,
        };
        self.puts(place, pid, child)
    }
    fn puts(&mut self, place: Place<S>, pid: Pid, child: Child) {
        let turn = if wrong!(ARowGoesByTheNumbers) {
            Turn {
                place: pid.get().into(),
                ..Turn::BEGIN
            }
        } else {
            child.turn
        };
        let child = Child { turn, ..child };
        if child.may_want {
            self.may_want = must(self.may_want.checked_add(1), "2^64 children")
        }
        let [stand, _] = child.stands();
        if let Some(so_many) = self.did.of(stand.half) {
            *so_many = must(so_many.checked_add(1), "2^64 children")
        }
        let twice = self.all.insert(place.number, pid, child);
        check(twice.is_none(), "two children have one number");
        for (room, stand) in place.stands.into_iter().zip(child.stands()) {
            let twice = self.row.insert(room, stand, pid);
            check(twice.is_none(), "two children have one turn")
        }
    }
    /// It keeps its turn.
    fn moves(&mut self, pid: Pid, group: Group) {
        let (place, mut child) = must(self.loses(pid), "a child moves that isn't its parent's");
        child.group = group;
        if wrong!(WhoeverMovesComesLast) {
            child.turn = self.next_turn()
        }
        // Whoever sleeps in a wait for this group finds it.
        self.news.child = (!matches!(child.life, Life::Lives)).then_some(OfAChild {
            pid,
            child,
            is_there: true,
            has_ended: false,
        });
        self.puts(place, pid, child)
    }
    /// It keeps its turn.
    fn is_another(&mut self, pid: Pid) {
        const NOT_ITS: &str = "a child becomes another program that isn't its parent's";
        let (place, mut child) = must(self.loses(pid), NOT_ITS);
        child.is_another = true;
        if !wrong!(AnotherProgramSendsTheSame) {
            child.at_its_end = Some(Signal::SIGCHLD)
        }
        self.puts(place, pid, child)
    }
    /// It has asked for a signal at its parent's end.
    fn one_may_want(&mut self, pid: Pid) {
        const NOT_ITS: &str = "a child wants a signal that isn't its parent's";
        let child = must(self.all.get_mut(&pid), NOT_ITS);
        if !mem::replace(&mut child.may_want, true) {
            self.may_want = must(self.may_want.checked_add(1), "2^64 children")
        }
    }
    fn may_want(&self, pid: Pid) -> bool {
        self.all.get(&pid).is_some_and(|child| child.may_want)
    }
    /// They keep their places in the row, so nobody has to look at each of them.
    fn their_parent_is_another(&mut self) {
        if wrong!(APlainWaitSeesTheOldOnes) {
            let mut next = Pid::new(1);
            while let Some((&pid, _)) = next.and_then(|next| self.all.starting_at(&next)) {
                let (place, mut child) = must(self.loses(pid), NOT_IN_THE_ROW);
                child.at_its_end = Some(Signal::SIGCHLD);
                self.puts(place, pid, child);
                next = pid.get().checked_add(1).and_then(Pid::new)
            }
        }
        self.program = self.program.next()
    }
    fn loses(&mut self, pid: Pid) -> Option<(Place<S>, Child)> {
        let (number, child) = self.all.take(&pid)?;
        if child.may_want {
            let left = self.may_want.checked_sub(1);
            self.may_want = must(left, "a child goes that wants a signal, and nobody knew")
        }
        let [stand, _] = child.stands();
        if let Some(so_many) = self.did.of(stand.half) {
            let left = so_many.checked_sub(1);
            *so_many = must(
                left,
                "a child goes that has done something, and nobody knew",
            )
        }
        let stands = (child.stands()).map(|stand| {
            let (room, _) = must(self.row.take(&stand), NOT_IN_THE_ROW);
            room
        });
        Some((Place { number, stands }, child))
    }
    /// The halves in which somebody may stand who lives.
    fn alive(&self) -> &'static [Half] {
        if self.did.stand == 0 && self.did.went_on == 0 {
            &Half::WITHOUT_NEWS
        } else {
            &Half::ALIVE
        }
    }
    /// Whoever stands first in this half of the row, or of a group's.
    fn begins_with(&self, group: Option<Group>, half: Half) -> Option<(&Stand, &Pid)> {
        let begin = Stand {
            group,
            half,
            sort: Sort::Ordinary,
            of: Of::Oldest,
            turn: Turn::FIRST,
        };
        let first = self.row.starting_at(&begin)?;
        ((first.0.group, first.0.half) == (group, half)).then_some(first)
    }
    /// The first ordinary one in this half of the row, or else one of the others.
    fn loses_first(&mut self, half: Half) -> Option<(Pid, Place<S>, Child)> {
        let (_, &pid) = self.begins_with(None, half)?;
        let (place, child) = must(self.loses(pid), NOT_IN_THE_ROW);
        Some((pid, place, child))
    }
    /// This thread leaves, and `oldest` is the oldest one that is left. From now on its children are that one's: see [`Children::whose`]. None of them is
    /// touched here. If it had made any before it was the oldest itself, they stay in its [`RowOf`], and somebody has to [sort](Children::sorts) them.
    ///
    /// `Err` if it has such a row, and another one is still being sorted. Then nothing has happened, and that one has to be done first. So there is
    /// never more than one, and no look for a child has to go through the rows of many who have left.
    ///
    /// Each child that it has wants to hear of this, if it has asked for a signal then: PR_SET_PDEATHSIG(2const). If this one is the oldest, that is
    /// also so for all that it has from others, and for orphans *(record: `parent_leaves`)*. So these too have to be gone through before the next one
    /// leaves. That includes those of the one that left before it, if they aren't sorted yet: their row is done first. If the process ends with it, all of them hear of that instead.
    ///
    /// Its row comes behind all that the oldest one has. If the one that goes was the oldest itself, it has others besides, from threads that went
    /// before it. Its own come before these, for every wait and also for whoever gets them all: that is their order on real Linux *(record:
    /// `wait4_threads-order`)*. So then its row comes to the front. If nobody is left, the process ends, and they go to its heir in this order.
    ///
    /// Nobody hears of it. A thread that sleeps in a wait with `__WNOTHREAD` looks again all the same, and may find one that has ended.
    ///
    /// Says whether the thread and its number go in this hold. They stay as long as one of its children may still have to hear of its end.
    fn thread_goes(
        &mut self,
        (nth, number): (Nth, Pid),
        oldest: Option<Nth>,
        who: Goes,
    ) -> Result<ItsPlace, RowOf> {
        let its = Of::Thread(nth);
        let who = match oldest {
            None if !wrong!(AProcessEndsTwiceForItsChildren) => Goes::ItsProcess,
            _ => who,
        };
        let all_it_had = Had {
            // Whatever this thread has made itself comes before that.
            next: Turn {
                within: i64::MIN,
                ..self.front
            },
            end: self.next,
            #[cfg(carrick_planted)]
            sort: Sort::Ordinary,
        };
        let tells = self.oldest == nth && self.may_want != 0 && who == Goes::ItAlone;
        // A row that is still being sorted is this one's too by now, and none of those in it has a place among the others yet.
        let has_a_row = self.left.is_some() && !wrong!(ARowIsMissedAtTheNextEnd);
        let had = Some(all_it_had).filter(|had| {
            tells && (has_a_row || self.next_of(had).is_some()) && !wrong!(OnlyItsOwnHear)
        });
        let mut its_place = ItsPlace::Goes;
        if self.first_in(its).is_some() || had.is_some() {
            if let Some(before) = self.left
                && !wrong!(ARowIsntDoneFirst)
            {
                return Err(before.row);
            }
            let comes_to = if self.oldest == nth && !wrong!(TheOldestOnesOwnComeLast) {
                self.front_turn()
            } else {
                self.next_turn()
            };
            let row = RowOf(nth);
            self.left = Some(Left {
                row,
                comes_to,
                who,
                had,
                still_there: None,
            });
            let somebody_hears = !self.nobody_hears_of(row) && !wrong!(ANumberOutlivesItsThread);
            let left = self.left.as_mut().filter(|_| somebody_hears);
            if let Some(left) = left
                && !wrong!(TheNumberGoesBeforeTheSignals)
            {
                left.still_there = Some(number);
                its_place = ItsPlace::Stays
            }
        }
        let has_ended = |of| {
            let mut sorts = [Sort::Ordinary, Sort::Clone].into_iter();
            sorts.any(|sort| self.first_of(None, Half::Over, sort, of).is_some())
        };
        // All that the next one hasn't had. So most leave without a question to anybody who sleeps.
        let gets = has_ended(its)
            || self.oldest == nth && {
                let left = self.left.map(
                    |Left {
                         row: RowOf(nth), ..
                     }| Of::Thread(nth),
                );
                has_ended(Of::Oldest) || left.is_some_and(has_ended)
            };
        self.news.is_the_oldest_ones = gets && !wrong!(TheNextOldestIsntTold);
        if !wrong!(NobodyIsTheOldestAfterwards) {
            self.oldest = oldest.unwrap_or(nth)
        }
        Ok(its_place)
    }
    /// So many children of this row come into the oldest thread's, each to its place there. Says whether the row is done, whoever has done it: it
    /// never goes on with the next one's.
    ///
    /// Whose they are doesn't change by it, and neither does their order. A wait may ask for one group or one sort, and would otherwise have to
    /// look through the rows of all who ever left, until one of them has such a child.
    #[must_use = "until this says so, it still has some"]
    fn sorts(&mut self, row: RowOf) -> bool {
        let at_once = if wrong!(AThreadsChildrenGoInOneHold) {
            usize::MAX
        } else {
            AT_ONCE
        };
        for _ in 0..at_once {
            if let Sorted::All(_) = self.sorts_one(row) {
                return true;
            }
        }
        false
    }
    /// Whether this row's thread can still be found.
    fn is_still_there(&self, row: RowOf) -> bool {
        let its = self.left.filter(|left| left.row == row);
        its.is_some_and(|left| left.still_there.is_some())
    }
    /// Whether no child in this row could hear that its thread has left.
    fn nobody_hears_of(&self, row: RowOf) -> bool {
        let its = self.left.filter(|left| left.row == row);
        let tells = its.is_some_and(|left| left.who == Goes::ItAlone);
        self.may_want == 0 || !tells || wrong!(AThreadsExitSendsNoSignal)
    }
    /// The next child in this row comes to its place. If there is none any more, the next one comes that the thread had besides, and stays where it is.
    fn sorts_one(&mut self, row: RowOf) -> Sorted {
        let Some(left) = &mut self.left else {
            return Sorted::All(None);
        };
        if left.row != row && !wrong!(WhoeverSortsGoesOn) {
            return Sorted::All(None);
        }
        let left = *left;
        let RowOf(nth) = left.row;
        if let Some(pid) = self.first_in(Of::Thread(nth)) {
            let (place, mut child) = must(self.loses(pid), NOT_IN_THE_ROW);
            child.of = Of::Oldest;
            child.turn = if wrong!(ARowGetsItsPlaceLate) {
                self.next_turn()
            } else {
                left.turn_of(child.turn)
            };
            if wrong!(WhoeverGetsAnotherThreadIsNew) {
                child.under = self.program
            }
            self.puts(place, pid, child);
            return Sorted::One(child.may_want.then_some(pid));
        }
        let had = left.had.filter(|_| self.may_want != 0);
        let Some((had, pid)) = had.and_then(|had| self.next_of(&had)) else {
            self.left = None;
            return Sorted::All(left.still_there.map(|number| (nth, number)));
        };
        self.left = Some(Left {
            had: Some(had),
            ..left
        });
        Sorted::One(Some(pid).filter(|pid| self.may_want(*pid)))
    }
    /// The next living child of these, and whoever comes behind it. By its turn alone: see [`Had`].
    fn next_of(&self, had: &Had) -> Option<(Had, Pid)> {
        let of_half = |half, sort| {
            let begin = Stand {
                group: None,
                half,
                sort,
                of: Of::Oldest,
                turn: had.next,
            };
            let (&stand, &pid) = self.row.starting_at(&begin)?;
            let turn = stand.turn;
            let is_one = Stand { turn, ..begin } == stand && turn < had.end;
            (is_one || Stand { turn, ..begin } == stand && wrong!(WhoeverComesLaterHearsToo))
                .then_some((turn, pid))
        };
        let of_sort = |sort| {
            let halves = self.alive().iter();
            halves.filter_map(|&half| of_half(half, sort)).min()
        };
        #[cfg(carrick_planted)]
        if wrong!(FirstOneSortAndThenTheOther) {
            let sort = had.sort;
            let Some((turn, pid)) = of_sort(sort) else {
                let clones = Had {
                    next: Turn::FIRST,
                    sort: Sort::Clone,
                    ..*had
                };
                return (sort == Sort::Ordinary)
                    .then(|| self.next_of(&clones))
                    .flatten();
            };
            let next = turn.behind();
            return Some((Had { next, ..*had }, pid));
        }
        let sorts = [Sort::Ordinary, Sort::Clone].into_iter();
        let (turn, pid) = sorts.filter_map(of_sort).min()?;
        let next = turn.behind();
        Some((Had { next, ..*had }, pid))
    }
    /// The first child in this row by its place, whatever its sort and whether it lives. So one that changes its sort is still met once.
    fn first_in(&self, of: Of) -> Option<Pid> {
        let halves = self.alive().iter().copied().chain([Half::Over]);
        let each = halves.flat_map(|half| [Sort::Ordinary, Sort::Clone].map(|sort| (half, sort)));
        let first = each.filter_map(|(half, sort)| self.first_of(None, half, sort, of));
        first.min().map(|(_, pid)| pid)
    }
    /// The thread whose child it is, if it stands in this row: its row's, or the oldest one if that one has left. Nothing else says so.
    fn whose(&self, of: Of) -> Nth {
        match of {
            Of::Thread(nth) if !self.has_left(nth) || wrong!(WhoeverLeftKeepsThem) => nth,
            Of::Oldest | Of::Thread(_) => self.oldest,
        }
    }
    /// Whether it has left, and its row is still being sorted.
    fn has_left(&self, nth: Nth) -> bool {
        self.left.is_some_and(|left| left.row == RowOf(nth))
    }
    /// The signal that this one sends when it ends.
    fn at_its_end(&self, pid: Pid) -> Option<Signal> {
        self.sent_by(self.all.get(&pid)?)
    }
    /// SIGCHLD if this parent has become another program since the child came: see [`begins_again`](Member::begins_again).
    fn sent_by(&self, child: &Child) -> Option<Signal> {
        let is_older = child.under != self.program || wrong!(EveryChildIsAnOldOne);
        if is_older && !wrong!(TheOldOnesSendTheSame) {
            Some(Signal::SIGCHLD)
        } else {
            child.at_its_end
        }
    }
    /// This process has ended like this. What its parent finds of it then.
    fn at_its_own_end(&self, how: Status) -> Over {
        let spent = if wrong!(GrandchildrenAreForgotten) {
            self.its
        } else {
            self.its.and(self.waited_for)
        };
        Over { how, spent }
    }
    /// Says whether it stays, for somebody to wait for. If this parent ignores its children, there never was a status. Whoever
    /// sleeps in a wait for it looks again now: see [`ended`](Children::ended).
    #[must_use]
    fn ends(&mut self, pid: Pid, over: &Over, remains: Remains) -> bool {
        #[cfg(carrick_planted)]
        if wrong!(AnEndIsntSeen) {
            self.news.planted.one_more_ends()
        }
        const NOT_ITS: &str = "a child ends that isn't its parent's";
        let (place, child) = must(self.loses(pid), NOT_ITS);
        let sent = if wrong!(TheOldOnesArentIgnored) {
            child.at_its_end
        } else {
            self.sent_by(&child)
        };
        let counts = sent == Some(Signal::SIGCHLD) || wrong!(AnySignalIsIgnored);
        let is_there = remains != Remains::Nothing || !counts || wrong!(IgnoredChildStays);
        let life = Life::Over(*over);
        let ended = OfAChild {
            pid,
            child: Child { life, ..child },
            is_there,
            has_ended: true,
        };
        self.news.child = Some(ended).filter(|_| is_there || !wrong!(AnIgnoredEndIsUnheard));
        if !is_there {
            if wrong!(AnIgnoredChildCounts) {
                self.waited_for = self.waited_for.and(over.spent)
            }
            return false;
        }
        let turn = if wrong!(WhoeverEndsFirstIsFirst) {
            self.next_turn()
        } else {
            child.turn
        };
        self.puts(
            place,
            pid,
            Child {
                turn,
                life,
                ..child
            },
        );
        true
    }
    /// The first one there with these that belongs to this thread, and its turn, if it's here for anybody.
    fn first_of(
        &self,
        group: Option<Group>,
        half: Half,
        sort: Sort,
        of: Of,
    ) -> Option<(Turn, Pid)> {
        let (its, turn, pid) = self.first_from(group, half, sort, of)?;
        (its == of).then_some((turn, pid))
    }
    /// The same for this thread and those behind it.
    fn first_from(
        &self,
        group: Option<Group>,
        half: Half,
        sort: Sort,
        of: Of,
    ) -> Option<(Of, Turn, Pid)> {
        let begin = Stand {
            group,
            half,
            sort,
            of,
            turn: Turn::FIRST,
        };
        let (&stand, &pid) = self.row.starting_at(&begin)?;
        let Stand { of, turn, .. } = stand;
        // Those that are still coming stand behind all others of the oldest thread.
        let is_one = Stand { of, turn, ..begin } == stand && self.is_here(turn);
        is_one.then_some((of, turn, pid))
    }
    /// The first one in these halves of the row, or of a group's, among those that this wait sees.
    ///
    /// A wait looks at its own thread's children first. Then come those of the younger threads, beginning with the oldest of these, and then
    /// those of the older ones, beginning with the oldest of all. No man page says so, but real Linux does it *(record:
    /// `wait4_threads-order`)*. With `__WNOTHREAD` it stops after its own: wait(2).
    ///
    /// What the oldest thread has made before it was the oldest comes before all else that it has.
    fn first(&self, group: Option<Group>, halves: &[Half], wants: &Wants<Means>) -> Option<Pid> {
        let sorts: &[Sort] = match wants.how.sees() {
            Sees::Ordinary => &[Sort::Ordinary],
            Sees::Clones if wrong!(ClonesAreAll) => &[Sort::Ordinary, Sort::Clone],
            Sees::Clones => &[Sort::Clone],
            Sees::All => &[Sort::Ordinary, Sort::Clone],
        };
        let each = || {
            halves
                .iter()
                .flat_map(|&half| sorts.iter().map(move |&sort| (half, sort)))
        };
        // The first one in this row.
        let of = |of| {
            let first = each().filter_map(|(half, sort)| self.first_of(group, half, sort, of));
            first.min()
        };
        let pid = |(_, pid)| pid;
        // The first one of those who were made after this thread. Whoever has left has no children of its own any more. There is only one such
        // row, so it's passed once at most.
        let after = |nth: Nth| {
            let first = |nth: Nth| {
                let from = Of::Thread(nth.after()?);
                let first =
                    each().filter_map(|(half, sort)| self.first_from(group, half, sort, from));
                first.min().map(|(of, _, pid)| (of, pid))
            };
            match first(nth)? {
                (Of::Thread(nth), _)
                    if self.has_left(nth) && !wrong!(WhoeverHasLeftIsStillYounger) =>
                {
                    first(nth).map(|(_, pid)| pid)
                }
                (_, pid) => Some(pid),
            }
        };
        let of_the_oldest = || {
            if let Some(own) = of(Of::Thread(self.oldest)) {
                return Some(own.1);
            }
            let sorted = of(Of::Oldest);
            let left = self.left.filter(|_| !wrong!(ALookForgetsWhoeverHasLeft));
            let left = left.and_then(|left| {
                let (turn, pid) = of(Of::Thread(left.row.0))?;
                Some((left.turn_of(turn), pid))
            });
            sorted.into_iter().chain(left).min().map(pid)
        };
        if wants.by == self.oldest || wrong!(EveryWaitIsTheFirstThreads) {
            let own = of_the_oldest();
            if wants.how.only_its_threads() {
                return own;
            }
            return own.or_else(|| after(self.oldest));
        }
        let own = of(Of::Thread(wants.by)).map(pid);
        if wants.how.only_its_threads() {
            return own;
        }
        // Nobody stands between the oldest one and this one who hasn't been looked at, if there is nobody behind this one. And whoever comes
        // before the oldest one has left.
        own.or_else(|| after(wants.by))
            .or_else(of_the_oldest)
            .or_else(|| after(self.oldest))
    }
    /// The child with this number, if it's here for anybody, and if this wait sees it.
    fn one(&self, pid: Pid, wants: &Wants<Means>) -> Option<&Child> {
        let is_own =
            |child: &&Child| self.may_have(child.of, wants) || wrong!(ANumberFindsAnyThreads);
        self.is_there(pid)
            .filter(is_own)
            .filter(|child| match wants.whom {
                Means::ThisOne(..) => wants.whom.has(pid, child.group, child.birth),
                Means::One(_) | Means::Group(_) | Means::All => true,
            })
            .filter(|child| child.is_seen(wants))
    }
    /// Whether this wait minds whose thread's child one is, and then whether it's its own thread's.
    fn may_have(&self, of: Of, wants: &Wants<Means>) -> bool {
        !wants.how.only_its_threads() || wants.by == self.whose(of)
    }
    /// The same, whoever asks.
    fn is_there(&self, pid: Pid) -> Option<&Child> {
        (self.all.get(&pid))
            .filter(|child| !matches!(child.life, Life::Taken) && self.is_here(child.turn))
    }
    /// The first of those that are meant and have done what this waits for.
    fn found(&self, wants: &Wants<Means>) -> Option<Pid> {
        if self.coming.is_some() && wrong!(WaitsStandStillMeanwhile) {
            return None;
        }
        // At most three of them, and most waits ask for one.
        let all = Half::OF_THOSE_WHO_DID;
        let takes = all.map(|half| wants.takes(half) && self.did.has(half));
        let halves: &[Half] = match takes {
            [true, false, false] => &[Half::Over],
            [false, true, false] => &[Half::Stands],
            [false, false, true] => &[Half::WentOn],
            [true, true, false] => &[Half::Over, Half::Stands],
            [true, false, true] => &[Half::Over, Half::WentOn],
            [false, true, true] => &[Half::Stands, Half::WentOn],
            [true, true, true] => &all,
            [false, false, false] => return None,
        };
        let pid = match wants.whom {
            Means::One(pid) if wrong!(ANumberThatIsntThereIsTheNext) => {
                *self.all.starting_at(&pid)?.0
            }
            Means::One(pid) | Means::ThisOne(pid, _) => pid,
            Means::Group(group) => self.first(Some(group), halves, wants)?,
            Means::All => self.first(None, halves, wants)?,
        };
        let [stand, _] = self.one(pid, wants)?.stands();
        wants.takes(stand.half).then_some(pid)
    }
    /// Whether any of its children could still be the one, now or later.
    fn has(&self, wants: &Wants<Means>) -> bool {
        self.has_a_living_one(wants) || self.found(wants).is_some()
    }
    fn has_a_living_one(&self, wants: &Wants<Means>) -> bool {
        match wants.whom {
            Means::One(pid) | Means::ThisOne(pid, _) => {
                let child = self.one(pid, wants);
                child.is_some_and(|child| {
                    matches!(child.life, Life::Lives | Life::Stands(_) | Life::WentOn)
                })
            }
            Means::Group(group) => self.has_one_alive(Some(group), wants),
            Means::All => self.has_one_alive(None, wants),
        }
    }
    /// Whoever asks for what.
    fn has_a_living_one_in(&self, group: Group) -> bool {
        let mut halves = self.alive().iter();
        halves.any(|&half| self.begins_with(Some(group), half).is_some())
    }
    /// Nearly always the first look finds one, and which one it is doesn't matter.
    fn has_one_alive(&self, group: Option<Group>, wants: &Wants<Means>) -> bool {
        let mut halves = self.alive().iter();
        halves.any(|&half| self.first(group, &[half], wants).is_some())
    }
    /// For whoever sleeps already: the child that it gets now, if one that it means has ended. `Err` if it has to sleep on.
    ///
    /// If none of them stays, it hears so when one of them ends, and at no other time. So if the last one goes to another group, it
    /// sleeps on: that one may come back, or another one may come (Linux 6.12, x86-64). A new wait hears at once that nobody is
    /// there: see [`Children::can_sleep`].
    ///
    /// All that a hold brings counts at once, the child that has ended and the orphans that came with it. So nobody hears "there is none"
    /// before somebody has looked for both.
    fn hears(&self, wants: &Wants<Means>) -> Result<Hears, CantSay> {
        let ended = self.news.child.as_ref().filter(|ended| {
            wants
                .whom
                .has(ended.pid, ended.child.group, ended.child.birth)
                && (self.may_have(ended.child.of, wants) || wrong!(ASleeperHearsOfAnyThreads))
        });
        let group = match wants.whom {
            // Whoever sleeps in a wait for one child has it already.
            Means::One(_) | Means::ThisOne(..) => None,
            Means::Group(group) => Some(Some(group)),
            Means::All => Some(None),
        };
        let orphans = self.news.came_in.zip(group);
        let orphans = orphans.filter(|_| self.may_have(Of::Oldest, wants));
        // An orphan is an ordinary child.
        let sees = !matches!(wants.how.sees(), Sees::Clones);
        let has = |orphans, group, half| {
            sees && wants.takes(half) && self.has_one_of(orphans, group, half)
        };
        // One may have stopped, or gone on, as its old parent was just leaving. Then its new one has had SIGCHLD already, and couldn't see it yet.
        let has_news =
            |orphans, group| has(orphans, group, Half::Stands) || has(orphans, group, Half::WentOn);
        let nobody = || ended.is_some_and(|ended| ended.has_ended) && self.nobody_lives(wants);
        if wrong!(NobodyIsLeftBeforeTheOrphansCount) && nobody() {
            return Ok(Hears::Nobody);
        }
        let is_there = ended.filter(|ended| ended.is_there && ended.child.is_seen(wants));
        let is_there = is_there.filter(|ended| {
            let [stand, _] = ended.child.stands();
            wants.takes(stand.half)
        });
        match (is_there, orphans) {
            (Some(OfAChild { child, .. }), _) if child.has_news() => return Ok(Hears::ThereIsNews),
            // It had nothing before, and this is all that has come.
            (Some(&OfAChild { pid, .. }), None) => return Ok(Hears::This(pid)),
            (_, Some((orphans, group))) if has_news(orphans, group) => {
                return Ok(Hears::ThereIsNews);
            }
            (Some(_), _) => return Ok(self.first_found(wants).unwrap_or(Hears::Nobody)),
            (None, Some((orphans, group))) if has(orphans, group, Half::Over) => {
                if let Some(got) = self.first_found(wants) {
                    return Ok(got);
                }
            }
            (None, _) => {}
        }
        // What counts is what has come, also if somebody else was faster.
        let concerns = ended.is_some_and(|ended| ended.has_ended)
            || orphans.is_some_and(|(orphans, group)| self.a_dead_one_came(orphans, group));
        if concerns && self.nobody_lives(wants) {
            return Ok(Hears::Nobody);
        }
        if self.news.is_the_oldest_ones
            && wants.how.only_its_threads()
            && wants.by == self.oldest
            && let Some(got) = self.first_found(wants)
        {
            return Ok(got);
        }
        Err(CantSay)
    }
    /// The first one that this wait [finds](Children::found), as a sleeper hears of it.
    fn first_found(&self, wants: &Wants<Means>) -> Option<Hears> {
        let pid = self.found(wants)?;
        let asks_for_news = wants.takes(Half::Stands) || wants.takes(Half::WentOn);
        let has_news = asks_for_news && self.all.get(&pid).is_some_and(Child::has_news);
        Some(if has_news {
            Hears::ThereIsNews
        } else {
            Hears::This(pid)
        })
    }
    /// Which of the two answers is for this group, of those that are kept for the hold. Whoever waits for yet another group looks for itself.
    ///
    /// Bare: a place in an array of two.
    fn kept_for(&self, group: Option<Group>) -> Option<usize> {
        match (group, self.news.child) {
            (None, _) => Some(0),
            (Some(group), Some(ended)) if ended.child.group == group => Some(1),
            (Some(_), _) => None,
        }
    }
    /// Whether one of these orphans had ended, stopped or gone on, and nobody has got that yet. If no dead one is left, the next one who asks
    /// knows it.
    fn has_one_of(&self, orphans: Coming, group: Option<Group>, half: Half) -> bool {
        if half != Half::Over {
            let look = || {
                let has_news = self.did.has(half) && !wrong!(ASleepingHeirHearsOnlyOfEnds);
                has_news && self.one_of(orphans, group, half).is_some()
            };
            let [stands, went_on] = &self.news.news_came;
            let kept = if half == Half::Stands {
                stands
            } else {
                went_on
            };
            let which = self.kept_for(group);
            let which = which.map(|which| {
                if wrong!(EachGroupHearsNewsOfAll) {
                    0
                } else {
                    which
                }
            });
            let kept = which.and_then(|which| kept.get(which));
            let kept = kept.filter(|_| !wrong!(EachSleeperLooksForTheNews));
            return kept.map_or_else(look, |kept| *kept.get_or_init(look));
        }
        let none_is_left =
            (self.kept_for(group)).and_then(|which| self.news.no_dead_left.get(which));
        if none_is_left.is_some_and(Cell::get) {
            return false;
        }
        let has = self.dead_one_of(orphans, group).is_some();
        if let Some(none_is_left) = none_is_left {
            none_is_left.set(!has)
        }
        has
    }
    /// Whether one had ended when they came.
    fn a_dead_one_came(&self, orphans: Coming, group: Option<Group>) -> bool {
        let look = || {
            let halves = if wrong!(WhoeverIsTakenNeverCame) {
                &[Half::Over][..]
            } else {
                &[Half::Over, Half::Taken]
            };
            let mut halves = halves.iter();
            halves.any(|&half| self.one_of(orphans, group, half).is_some())
        };
        let kept = self
            .kept_for(group)
            .and_then(|which| self.news.dead_came.get(which));
        match kept {
            Some(kept) => *kept.get_or_init(look),
            None => look(),
        }
    }
    /// Whether no child is left that this wait means and that could still end. It is asked only about one that has ended, or that has come
    /// here and had ended.
    fn nobody_lives(&self, wants: &Wants<Means>) -> bool {
        if wrong!(LivingIsNobody) {
            return true;
        }
        let (group, places) = match wants.whom {
            // That was the one.
            Means::One(_) | Means::ThisOne(..) => return true,
            // One thread, and only one, asks for its own.
            _ if wants.how.only_its_threads() => return self.has_nobody(wants),
            Means::Group(group) => (Some(group), &self.news.living[1]),
            Means::All => (None, &self.news.living[0]),
        };
        let [ordinary, clone] = places;
        let any = |sort, place: &OnceCell<bool>| {
            *place.get_or_init(|| {
                self.alive().iter().any(|&half| {
                    let from = |of| self.first_from(group, half, sort, of);
                    // Behind the oldest thread's there may be some that are still coming.
                    from(Of::Oldest).is_some() || from(Of::Thread(Nth::FIRST)).is_some()
                })
            })
        };
        let any = match wants.how.sees() {
            Sees::Ordinary => any(Sort::Ordinary, ordinary),
            Sees::Clones => any(Sort::Clone, clone),
            Sees::All => any(Sort::Ordinary, ordinary) || any(Sort::Clone, clone),
        };
        !any
    }
}
/// Nothing that this sleeper means has happened.
struct CantSay;
impl News {
    const fn nothing() -> News {
        News {
            child: None,
            came_in: None,
            is_the_oldest_ones: false,
            living: [const { [const { OnceCell::new() }; 2] }; 2],
            dead_came: [const { OnceCell::new() }; 2],
            no_dead_left: [const { Cell::new(false) }; 2],
            has_said: Cell::new(None),
            news_came: [const { [const { OnceCell::new() }; 2] }; 2],
            #[cfg(carrick_planted)]
            planted: planted::Unseen::new(),
        }
    }
    fn is_nothing(&self) -> bool {
        self.child.is_none() && self.came_in.is_none() && !self.is_the_oldest_ones
    }
}
impl Wants<Means> {
    /// Whether it asks for what such a child did.
    fn takes(&self, half: Half) -> bool {
        match half {
            Half::Over => self.how.for_ends() || wrong!(AnEndIsAStop),
            Half::Stands => self.how.for_stops() || wrong!(EveryWaitAsksForStops),
            Half::WentOn => self.how.for_continues(),
            Half::Living | Half::Taken => false,
        }
    }
}
const ASKS: &str = "a process that nobody knows asks";
const NOT_IN_THE_ROW: &str = "a child isn't in its parent's row, or only there";
impl<S: Sys> State for Children<S> {
    /// Of a stop and of going on they hear in rounds, because nobody takes that as they are looked at. Of all else they hear in one hold.
    type Shared = AlsoInRounds;
    type Want = Wants<Means>;
    type Got = Handed;
    const NAME: &'static str = "the end of a child";
    /// A new wait looks at all children, and whoever sleeps already hears only of what has just happened.
    fn ready(&self, _: &AlsoInRounds, wants: &Wants<Means>) -> bool {
        #[cfg(carrick_planted)]
        if self.news.planted.looks_away() {
            return false;
        }
        #[cfg(carrick_planted)]
        if self.news.is_nothing() && self.news.planted.nobody_else_hears() {
            return false;
        }
        if self.news.is_nothing() || wrong!(ASleeperLooksAtAll) {
            let says = self.first_found(wants);
            self.news.has_said.set(says);
            return says.is_some() || wrong!(WhoeverLeavesIsGone) && self.has_nobody(wants);
        }
        let says = self.hears(wants).ok();
        self.news.has_said.set(says);
        says.is_some()
    }
    /// The check isn't fooled by the mistake that hides news from all but one.
    #[cfg(carrick_planted)]
    fn ready_for_audit(&self, shared: &AlsoInRounds, wants: &Wants<Means>) -> bool {
        let is_hidden = self.news.is_nothing() && self.news.planted.nobody_else_hears();
        self.ready(shared, wants) || is_hidden && self.found(wants).is_some()
    }
    /// Nothing has happened that a sleeper could mean.
    fn is_over(&self) -> bool {
        // Whoever shows orphans too early shows them to whoever sleeps, too.
        if wrong!(OrphansComeBeforeTheirParentGoes) {
            return false;
        }
        self.news.is_nothing() && !wrong!(WhoeverLeavesIsGone)
    }
    fn take(&mut self, _: &AlsoInRounds, wants: &Wants<Means>) -> Handed {
        let whom = if wrong!(AnyChildWillDo) {
            Means::All
        } else {
            wants.whom
        };
        let wants = &Wants { whom, ..*wants };
        // `ready` has just asked the same, and a look may be dear.
        let said = self.news.has_said.take();
        let said = said.filter(|_| !wrong!(AnyChildWillDo));
        let said = said.filter(|_| !wrong!(WhoeverGetsOneLooksTwice));
        let got = said.unwrap_or_else(|| {
            let again = if self.news.is_nothing() {
                self.first_found(wants)
            } else {
                self.hears(wants).ok()
            };
            again.unwrap_or(Hears::Nobody)
        });
        let pid = match got {
            Hears::This(pid) => pid,
            // The news stays, and everybody is woken who sleeps for it. If only one were, it might find another child first, and the rest would sleep on.
            Hears::ThereIsNews => {
                #[cfg(carrick_planted)]
                if wrong!(OneSleeperLooksForAll) {
                    self.news.planted.one_has_heard()
                }
                return Handed::LooksItself;
            }
            Hears::Nobody => return Handed::Its(Got::Nobody),
        };
        let takes = !wants.how.only_looks();
        let life = self.all.get(&pid).map(|child| child.life);
        let over = match life {
            Some(Life::Over(over)) => over,
            Some(Life::Lives | Life::Stands(_) | Life::WentOn | Life::Taken) | None => {
                stop("a wait takes a child that hasn't ended")
            }
        };
        let Over { spent, .. } = over;
        let stays = if takes {
            wrong!(TwoWaitsGetOneChild)
        } else {
            !wrong!(ALookTakes)
        };
        if !stays {
            self.is_taken(pid);
            self.is_no_news_any_more(pid)
        }
        if takes || wrong!(ALookAddsToo) {
            self.waited_for = self.waited_for.and(spent)
        }
        #[cfg(carrick_planted)]
        let over = planted::may_swap(self, over);
        Handed::Its(Got::Child(pid, over.how.into(), spent))
    }
}
impl<S: Sys> InRounds for Children<S> {
    /// A look here is a whole wait: it asks the row up to 36 times, for each half, each sort, and each place where a thread's children may stand. With
    /// 1,000 children the dearest one takes about 420 steps, and a hold may take 6,000. Whoever finds something is told what the look has found, and nobody
    /// looks again for that. With this many there is room for a row that is 20 deep.
    const A_PORTION: usize = 8;
}
impl<S: Sys> Children<S> {
    /// Whoever sleeps and hasn't been asked yet doesn't get it too.
    fn is_no_news_any_more(&mut self, pid: Pid) {
        if let Some(child) = self.news.child.as_mut().filter(|child| child.pid == pid) {
            child.is_there = false
        }
    }
    /// It keeps its turn. An entry that has an end takes nothing else, so nothing that is told late can hide that. Then this is `None`.
    fn puts_life(&mut self, pid: Pid, life: Life) -> Option<Child> {
        let is_over = match self.all.get(&pid)?.life {
            Life::Over(_) | Life::Taken => !wrong!(LateNewsHidesAnEnd),
            Life::Lives | Life::Stands(_) | Life::WentOn => false,
        };
        if is_over {
            return None;
        }
        let (place, child) = must(self.loses(pid), NOT_IN_THE_ROW);
        let child = Child { life, ..child };
        self.puts(place, pid, child);
        Some(child)
    }
    /// It stands, or goes on. That takes the place of what nobody has asked for yet: wait(2). Whoever sleeps in a wait finds it in the round that
    /// this begins. If another parent is just leaving it these, whoever sleeps hears of it once that one [has left](Children::orphans_are_here).
    fn does(&mut self, pid: Pid, life: Life) {
        self.puts_life(pid, life);
        #[cfg(carrick_planted)]
        self.news.planted.news_comes()
    }
    /// A wait gets the news of one that has stopped or gone on. It lives. Unless this wait only looks, nobody else hears of that.
    fn takes_news(&mut self, pid: Pid, wants: &Wants<Means>, _: &GoesOn<'_>) -> Got {
        let did = match self.all.get(&pid).map(|child| child.life) {
            Some(Life::Stands(signal)) => ChildDid::Stopped(signal),
            Some(Life::WentOn) => ChildDid::WentOn,
            Some(Life::Lives | Life::Over(_) | Life::Taken) | None => {
                stop("news of a child goes without the family's lock")
            }
        };
        if !wants.how.only_looks() && !wrong!(BothWaitersHearIt) {
            self.news_is_over(pid)
        }
        Got::Child(pid, did, Spent::NOTHING)
    }
    /// Nobody hears any more that it has stopped, or gone on.
    fn news_is_over(&mut self, pid: Pid) {
        self.puts_life(pid, Life::Lives);
    }
    /// Somebody has got it. An orphan that has just come in stays until [all is told](Children::all_is_told).
    fn is_taken(&mut self, pid: Pid) {
        let Some((place, child)) = self.loses(pid) else {
            return;
        };
        if (self.news.came_in).is_some_and(|orphans| orphans.has(child.turn)) {
            let life = Life::Taken;
            self.puts(place, pid, Child { life, ..child })
        }
    }
}
/// A wait can't sleep, or it needs the family's lock for its answer.
struct CantSleep;
impl<S: Sys> Children<S> {
    fn has_nobody(&self, wants: &Wants<Means>) -> bool {
        !self.has(wants) || wrong!(LivingIsNobody)
    }
    /// What a wait does that begins now. It looks once for a child that has ended, and once for one that lives.
    fn begins(&self, wants: &Wants<Means>) -> Begun {
        if let Some(pid) = self.found(wants) {
            return match self.all.get(&pid) {
                Some(child) if child.has_news() => Begun::HasNews(pid),
                _ => Begun::Takes(pid),
            };
        }
        let at_once = wants.how.at_once() && !wrong!(AtOnceWaits);
        let nobody = !self.has_a_living_one(wants) || wrong!(LivingIsNobody);
        if !at_once && (!nobody || wrong!(NobodyIsForgotten)) {
            Begun::Sleeps
        } else if nobody {
            Begun::Hears(Got::Nobody)
        } else {
            Begun::Hears(Got::NotYet)
        }
    }
    /// A wait begins. It may take one that has ended, or sleep if one of those that it means still lives.
    fn can_sleep(&self, wants: &Wants<Means>) -> Result<(), CantSleep> {
        match self.begins(wants) {
            Begun::Takes(_) | Begun::Sleeps => Ok(()),
            Begun::HasNews(_) | Begun::Hears(_) => Err(CantSleep),
        }
    }
    /// What a new wait hears.
    fn answers(&mut self, wants: &Wants<Means>) -> Answer {
        match self.begins(wants) {
            Begun::Takes(pid) => {
                // `ready` may have found something for a sleeper whose wait had just ended otherwise. Nobody has taken that, and it isn't for this wait.
                if !wrong!(AWaitGetsWhatAnotherLeft) {
                    self.news.has_said.set(Some(Hears::This(pid)))
                }
                match self.take(&AlsoInRounds::default(), wants) {
                    Handed::Its(got) => Answer::Says(got),
                    Handed::LooksItself => stop("only an end is taken here"),
                }
            }
            Begun::HasNews(pid) => Answer::HasNews(pid),
            Begun::Sleeps => Answer::Sleeps,
            Begun::Hears(got) => Answer::Says(got),
        }
    }
}
/// See [`Children::begins`].
enum Begun {
    /// It gets this one, which has ended.
    Takes(Pid),
    HasNews(Pid),
    Sleeps,
    Hears(Got),
}
/// What only planted mistakes need.
#[cfg(carrick_planted)]
mod planted {
    use super::*;
    use core::mem::ManuallyDrop;

    /// Whoever looks next after every eighth end doesn't see it.
    pub(super) struct Unseen {
        /// Bare: a count of ends, up to 8.
        ends: u8,
        now: Cell<bool>,
        /// Somebody has heard of a stop, and nobody else shall.
        one_has: bool,
    }
    impl Unseen {
        pub(super) const fn new() -> Self {
            Unseen {
                ends: 0,
                now: Cell::new(false),
                one_has: false,
            }
        }
        pub(super) fn news_comes(&mut self) {
            self.one_has = false
        }
        pub(super) fn one_has_heard(&mut self) {
            self.one_has = true
        }
        pub(super) fn nobody_else_hears(&self) -> bool {
            self.one_has
        }
        pub(super) fn one_more_ends(&mut self) {
            self.ends = self.ends.wrapping_add(1) % 8;
            self.now.set(self.ends == 0)
        }
        pub(super) fn looks_away(&self) -> bool {
            self.now.replace(false)
        }
    }
    /// This one's end goes to the next one that is over too, and that one's comes back.
    pub(super) fn may_swap<S: Sys>(all: &mut Children<S>, over: Over) -> Over {
        let next = all.begins_with(None, Half::Over).map(|(_, &pid)| pid);
        let next = next.filter(|_| wrong!(TwoSwapTheirEnds));
        let Some(next) = next.and_then(|next| all.all.get_mut(&next)) else {
            return over;
        };
        match mem::replace(&mut next.life, Life::Over(over)) {
            Life::Over(its) => its,
            Life::Lives | Life::Stands(_) | Life::WentOn | Life::Taken => stop("it is over"),
        }
    }
    /// Whoever has ended is never given back.
    pub(super) fn stays<S: Sys>(gone: &Person<S>) {
        if let Person::Lives { member, .. } = gone {
            let _for_ever = ManuallyDrop::new(member.clone());
        }
    }
}

/// State letter shown in field 3 of `/proc/<pid>/stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ThreadState {
    Running,
    Sleeping,
    /// No signal ends its sleep *(record: `proc_asleep`)*.
    SleepingDeep,
    Stopped,
    Zombie,
}
impl ThreadState {
    /// One rule for a live thread's state in both `/proc/.../stat` and `/proc/.../status`.
    pub(crate) const fn of_live(live: signal::LiveState) -> ThreadState {
        match live {
            signal::LiveState::Stopped => ThreadState::Stopped,
            signal::LiveState::Sleeping => ThreadState::Sleeping,
            signal::LiveState::SleepingDeep => ThreadState::SleepingDeep,
            signal::LiveState::Running => ThreadState::Running,
        }
    }
    /// Bare: ASCII state letter (`R`, `S`, `D`, `T`, `Z`).
    pub(crate) const fn letter(self) -> u8 {
        match self {
            ThreadState::Running => b'R',
            ThreadState::Sleeping => b'S',
            ThreadState::SleepingDeep => b'D',
            ThreadState::Stopped => b'T',
            ThreadState::Zombie => b'Z',
        }
    }
}

/// Read-only snapshot of one process or thread for `/proc/.../stat`.
#[derive(Clone, Copy)]
pub(crate) struct ProcStat {
    pub(crate) tid: Tid,
    pub(crate) name: ThreadName,
    pub(crate) state: ThreadState,
    pub(crate) ppid: Option<Pid>,
    pub(crate) pgrp: Group,
    pub(crate) session: Session,
    /// Bare: count of threads in this process.
    pub(crate) num_threads: u32,
}

/// Read-only snapshot of one process or thread for `/proc/.../status`.
#[derive(Clone, Copy)]
pub(crate) struct ProcStatus {
    pub(crate) tgid: Pid,
    pub(crate) tid: Tid,
    pub(crate) ppid: Option<Pid>,
    pub(crate) name: ThreadName,
    pub(crate) state: ThreadState,
    /// Bare: count of threads in this process.
    pub(crate) num_threads: u32,
    pub(crate) sig_pnd: carrick_linux_abi::SignalSet,
    pub(crate) shd_pnd: carrick_linux_abi::SignalSet,
    pub(crate) sig_blk: carrick_linux_abi::SignalSet,
    pub(crate) sig_ign: carrick_linux_abi::SignalSet,
    pub(crate) sig_cgt: carrick_linux_abi::SignalSet,
}

/// Why writing `/proc/<pid>/comm` or `/proc/<pid>/task/<tid>/comm` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProcCommError {
    /// Target belongs to a different process (`EINVAL`).
    OtherProcess,
    /// Target thread or process has exited (`ESRCH`).
    Gone,
}

/// Monotonic birth sequence number never given out twice to a process or thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Birth(NonZeroU64);
impl Birth {
    /// Bare: monotonic birth sequence number.
    pub(crate) const fn new(raw: NonZeroU64) -> Self {
        Birth(raw)
    }
    /// Bare: monotonic birth sequence number.
    pub(crate) const fn get(self) -> NonZeroU64 {
        self.0
    }
}

/// A process or thread number paired with its monotonic birth, used across `/proc` calls so
/// `family.rs` stays independent of `carrick-files` (for `carrick-kernel` models).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProcNamed {
    /// Bare: process or thread number.
    nr: u32,
    birth: Birth,
}
impl ProcNamed {
    /// Bare: process or thread number.
    pub(crate) const fn new(nr: u32, birth: Birth) -> Self {
        ProcNamed { nr, birth }
    }
    /// Bare: process or thread number.
    pub(crate) const fn nr(self) -> u32 {
        self.nr
    }
    pub(crate) const fn birth(self) -> Birth {
        self.birth
    }
}

/// Stack-allocated portion of named processes or threads returned by a single bounded `FamilyL` hold.
pub(crate) struct ProcBatch {
    pub(crate) items: [ProcNamed; 16],
    /// Bare: count of valid entries in `items`.
    pub(crate) len: usize,
    /// If `Some(next)`, more entries may exist starting at `next` (even when `len == 0`).
    ///
    /// Bare: next PID/TID cursor.
    pub(crate) next_mark: Option<u64>,
}
impl ProcBatch {
    const EMPTY_NAMED: ProcNamed = ProcNamed::new(0, Birth::new(NonZeroU64::MIN));
    const fn empty() -> Self {
        ProcBatch {
            items: [Self::EMPTY_NAMED; 16],
            len: 0,
            next_mark: None,
        }
    }
}

/// Why `/proc` access to a process's state was refused.
pub(crate) enum ProcReadRefused {
    Gone,
    Denied,
}

/// Which `/proc` entry is checking ptrace access.
enum ProcLook {
    Syscall,
    Exe,
}

/// Verified process/thread entry returned by [`Known::check_named`] inside a single `FamilyL` hold.
struct Checked<'a, S: Sys> {
    owner_pid: Pid,
    owner: &'a Number<S>,
    tid: Tid,
    is_leader: bool,
    nth: Option<Nth>,
}

impl<S: Sys> Known<S> {
    /// The single function that verifies a [`ProcNamed`] (number and birth) under
    /// `FamilyL`, returning the owning process and thread identity without releasing the lock.
    fn check_named(&self, named: ProcNamed) -> Option<Checked<'_, S>> {
        let nr = Pid::new(named.nr())?;
        let entry = self.people.get(&nr)?;
        match &entry.person {
            Person::Lives { .. } | Person::Left { .. } => {
                if !wrong!(ANumberIsSomebody) && entry.birth != Some(named.birth().get()) {
                    return None;
                }
                Some(Checked {
                    owner_pid: nr,
                    owner: entry,
                    tid: Tid::first_of(nr),
                    is_leader: true,
                    nth: None,
                })
            }
            Person::Thread { of, nth, .. } => {
                let ignore = wrong!(ANumberIsSomebody);
                let ignore_thread = wrong!(AThreadLookIgnoresBirth);
                if !ignore && !ignore_thread && entry.birth != Some(named.birth().get()) {
                    return None;
                }
                let owner = self.people.get(of)?;
                if !matches!(owner.person, Person::Lives { .. } | Person::Left { .. }) {
                    return None;
                }
                Some(Checked {
                    owner_pid: *of,
                    owner,
                    tid: Tid::first_of(nr),
                    is_leader: false,
                    nth: Some(*nth),
                })
            }
            Person::Comes | Person::OnlyAName(_) => None,
        }
    }
}

/// Maximum number of `Known::people` entries scanned in one `FamilyL` hold for `/proc` listings.
const PROC_SCAN_LIMIT: usize = 64;

/// Snapshot of a thread's active system call for `/proc/<pid>/syscall` and
/// `/proc/<pid>/task/<tid>/syscall` (`proc_pid_syscall(5)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProcSyscall {
    Running,
    Waiting(WaitingIn),
    /// Its process has stopped, and it has counted itself among those that stand. It may be on its way to its sleep still.
    Stands(WaitingIn),
    Zombie,
}

impl<S: Sys> Family<S> {
    /// Planted mistake `AProcessKeepsItsProc`: holds a self-reference in `Known` so the container's
    /// `/proc` / `Family` ring never tears down.
    pub(crate) fn leak_for_planted(this: &Ref<Family<S>>, at: &mut At<'_, Top>) {
        #[cfg(carrick_planted)]
        if wrong!(AProcessKeepsItsProc) {
            this.known.with(at, |known, _| {
                known.leak = Some(this.clone());
            });
        }
        #[cfg(not(carrick_planted))]
        let _ = (this, at);
    }

    /// Resolves `/proc/<nr>` (a living process, zombie, or sibling thread) in this namespace.
    ///
    /// This is the only `/proc` entry point that takes a bare number from a path component;
    /// it resolves the number once under `FamilyL` and returns a [`ProcNamed`] carrying
    /// the birth of `nr` itself.
    pub(crate) fn proc_find_root(&self, at: &mut At<'_, Drain>, nr: Pid) -> Option<ProcNamed> {
        self.known.with(at, |known, _| {
            let entry = known.people.get(&nr)?;
            match &entry.person {
                Person::Lives { .. } | Person::Left { .. } => {
                    Some(ProcNamed::new(nr.get(), Birth::new(entry.birth?)))
                }
                Person::Thread { of, .. } => {
                    let owner = known.people.get(of)?;
                    if !matches!(owner.person, Person::Lives { .. } | Person::Left { .. }) {
                        return None;
                    }
                    Some(ProcNamed::new(nr.get(), Birth::new(entry.birth?)))
                }
                Person::Comes | Person::OnlyAName(_) => None,
            }
        })
    }

    /// Resolves `<tid_nr>` inside `/proc/<parent>/task` in a single `FamilyL` hold.
    ///
    /// Returns `Err(())` if `parent` has gone (so the caller returns `FileEnd::Gone` / `ESRCH`),
    /// `Ok(None)` if `parent` is alive and `tid_nr` is not one of its threads (`ENOENT`), or
    /// `Ok(Some(named))` with the thread's own [`ProcNamed`].
    pub(crate) fn proc_find_task(
        &self,
        at: &mut At<'_, Drain>,
        parent: ProcNamed,
        tid_nr: Option<Pid>,
    ) -> Result<Option<ProcNamed>, ()> {
        self.known.with(at, |known, _| {
            let checked = known.check_named(parent).ok_or(())?;
            let Some(tid_nr) = tid_nr else {
                return Ok(None);
            };
            if tid_nr == checked.owner_pid {
                return Ok(checked
                    .owner
                    .birth
                    .map(|b| ProcNamed::new(tid_nr.get(), Birth::new(b))));
            }
            let Some(entry) = known.people.get(&tid_nr) else {
                return Ok(None);
            };
            match entry.person {
                Person::Thread { of, .. } if of == checked.owner_pid => Ok(entry
                    .birth
                    .map(|b| ProcNamed::new(tid_nr.get(), Birth::new(b)))),
                Person::Comes
                | Person::Lives { .. }
                | Person::Left { .. }
                | Person::Thread { .. }
                | Person::OnlyAName(_) => Ok(None),
            }
        })
    }

    /// Checks whether `named` still exists with its recorded birth in a single `FamilyL` hold.
    pub(crate) fn proc_check_named(&self, at: &mut At<'_, Drain>, named: ProcNamed) -> bool {
        self.known
            .with(at, |known, _| known.check_named(named).is_some())
    }

    /// Single-hold snapshot of `target` under `FamilyL -> SignalsL` (or `FamilyL` alone for a
    /// zombie). Never wakes, stops, or waits for any thread.
    pub(crate) fn proc_stat(&self, at: &mut At<'_, Drain>, target: ProcNamed) -> Option<ProcStat> {
        if wrong!(ProcLooksInTwoHolds) {
            return self.proc_stat_two_holds(at, target);
        }
        self.known.with(at, |known, at| {
            let checked = known.check_named(target)?;
            match &checked.owner.person {
                Person::Left {
                    parent,
                    belongs,
                    name,
                    ..
                } => {
                    if !checked.is_leader {
                        return None;
                    }
                    Some(ProcStat {
                        tid: checked.tid,
                        name: *name,
                        state: ThreadState::Zombie,
                        ppid: *parent,
                        pgrp: belongs.group,
                        session: belongs.session,
                        num_threads: 1,
                    })
                }
                Person::Lives {
                    member,
                    parent,
                    belongs,
                    main,
                    ..
                } => {
                    let nth = checked.nth.unwrap_or(*main);
                    if let Some(ts) = member.signals.proc_thread_stat(at, nth, *main) {
                        let state = ThreadState::of_live(ts.state);
                        Some(ProcStat {
                            tid: checked.tid,
                            name: ts.name,
                            state,
                            ppid: *parent,
                            pgrp: belongs.group,
                            session: belongs.session,
                            num_threads: ts.threads,
                        })
                    } else if checked.is_leader {
                        // Leader exited while sibling threads still live: leader is 'Z'.
                        let (name, num_threads) = member.signals.exited_leader_stat(at);
                        Some(ProcStat {
                            tid: checked.tid,
                            name,
                            state: ThreadState::Zombie,
                            ppid: *parent,
                            pgrp: belongs.group,
                            session: belongs.session,
                            num_threads,
                        })
                    } else {
                        None
                    }
                }
                Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => None,
            }
        })
    }

    /// Single-hold snapshot of `target` for `/proc/.../status` under `FamilyL -> SignalsL`
    /// (or `FamilyL` alone for a zombie). Never wakes, stops, or waits for any thread.
    pub(crate) fn proc_status(
        &self,
        at: &mut At<'_, Drain>,
        target: ProcNamed,
    ) -> Option<ProcStatus> {
        self.known.with(at, |known, at| {
            let checked = known.check_named(target)?;
            match &checked.owner.person {
                Person::Left {
                    parent,
                    name,
                    masks,
                    ..
                } => {
                    if !checked.is_leader {
                        return None;
                    }
                    let masks = if wrong!(ProcStatusZombieZeroMasks) {
                        signal::SignalMasks::EMPTY
                    } else {
                        *masks
                    };
                    Some(ProcStatus {
                        tgid: checked.owner_pid,
                        tid: checked.tid,
                        ppid: *parent,
                        name: *name,
                        state: ThreadState::Zombie,
                        num_threads: 1,
                        sig_pnd: masks.sig_pnd,
                        shd_pnd: masks.shd_pnd,
                        sig_blk: masks.sig_blk,
                        sig_ign: masks.sig_ign,
                        sig_cgt: masks.sig_cgt,
                    })
                }
                Person::Lives {
                    member,
                    parent,
                    main,
                    ..
                } => {
                    let nth = checked.nth.unwrap_or(*main);
                    if let Some(ts) = member.signals.proc_thread_status(at, nth, *main) {
                        let state = ThreadState::of_live(ts.state);
                        Some(ProcStatus {
                            tgid: checked.owner_pid,
                            tid: checked.tid,
                            ppid: *parent,
                            name: ts.name,
                            state,
                            num_threads: ts.threads,
                            sig_pnd: ts.masks.sig_pnd,
                            shd_pnd: ts.masks.shd_pnd,
                            sig_blk: ts.masks.sig_blk,
                            sig_ign: ts.masks.sig_ign,
                            sig_cgt: ts.masks.sig_cgt,
                        })
                    } else if checked.is_leader {
                        let ts = member.signals.exited_leader_status(at);
                        Some(ProcStatus {
                            tgid: checked.owner_pid,
                            tid: checked.tid,
                            ppid: *parent,
                            name: ts.name,
                            state: ThreadState::Zombie,
                            num_threads: ts.threads,
                            sig_pnd: ts.masks.sig_pnd,
                            shd_pnd: ts.masks.shd_pnd,
                            sig_blk: ts.masks.sig_blk,
                            sig_ign: ts.masks.sig_ign,
                            sig_cgt: ts.masks.sig_cgt,
                        })
                    } else {
                        None
                    }
                }
                Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => None,
            }
        })
    }

    /// Updates a thread's name via `/proc/<pid>/comm` or `/proc/<pid>/task/<tid>/comm`,
    /// including an exited leader while sibling threads still live. Only threads of the same
    /// process may write (`ProcCommError::OtherProcess` -> `EINVAL`); an exited non-leader
    /// thread or exited process returns `ProcCommError::Gone` (`ESRCH`).
    pub(crate) fn proc_set_comm(
        &self,
        at: &mut At<'_, Drain>,
        asker_pid: Pid,
        target: ProcNamed,
        name: ThreadName,
    ) -> Result<(), ProcCommError> {
        self.known.with(at, |known, at| {
            let Some(checked) = known.check_named(target) else {
                return Err(ProcCommError::Gone);
            };
            if checked.owner_pid != asker_pid && !wrong!(ProcCommAllowsOtherProcess) {
                return Err(ProcCommError::OtherProcess);
            }
            match &checked.owner.person {
                Person::Lives { member, main, .. } => {
                    let nth = checked.nth.unwrap_or(*main);
                    let numbered = if checked.is_leader {
                        signal::Numbered::AsItsProcess
                    } else {
                        signal::Numbered::ByItself
                    };
                    if member.signals.set_thread_name(at, nth, numbered, name) {
                        Ok(())
                    } else {
                        Err(ProcCommError::Gone)
                    }
                }
                Person::Left { .. }
                | Person::Comes
                | Person::Thread { .. }
                | Person::OnlyAName(_) => Err(ProcCommError::Gone),
            }
        })
    }

    /// Single access check shared by `/proc/<pid>/syscall` and `/proc/<pid>/exe`:
    /// who may inspect another process goes by the same rule as `get_robust_list` (`About::may_look`).
    /// An unknown asker is always refused.
    fn proc_may_read<'a>(
        at: &mut At<'_, FamilyL>,
        checked: &Checked<'a, S>,
        asker_pid: Option<Pid>,
        look: ProcLook,
    ) -> Result<&'a About<S>, ProcReadRefused> {
        let Some(asker_pid) = asker_pid else {
            return Err(ProcReadRefused::Denied);
        };
        let about = checked.owner.person.about().ok_or(ProcReadRefused::Gone)?;
        let ignored = match look {
            ProcLook::Syscall => wrong!(ProcSyscallIgnoresMayLook),
            ProcLook::Exe => wrong!(ProcExeIgnoresMayLook),
        };
        if checked.owner_pid != asker_pid && !ignored && !about.may_look(at) {
            return Err(ProcReadRefused::Denied);
        }
        Ok(about)
    }

    /// Single-hold snapshot of `target` for `/proc/.../syscall` under `FamilyL -> SignalsL`
    /// (or `FamilyL` alone for a zombie). Never wakes, stops, or waits for any thread.
    ///
    /// Who may read another process's file goes by the same rule as `get_robust_list`.
    /// When `asker` is `Some((asker_pid, asker_tid, call))` and `target` is that same live thread,
    /// returns `ProcSyscall::Waiting(call)` using the caller's own active call registers.
    pub(crate) fn proc_syscall(
        &self,
        at: &mut At<'_, Drain>,
        target: ProcNamed,
        asker: Option<(Pid, Tid, WaitingIn)>,
    ) -> Result<ProcSyscall, Errno> {
        self.known.with(at, |known, at| {
            let checked = known.check_named(target).ok_or(Errno::ESRCH)?;
            let Some((asker_pid, asker_tid, call)) = asker else {
                return Err(Errno::EPERM);
            };
            Self::proc_may_read(at, &checked, Some(asker_pid), ProcLook::Syscall).map_err(
                |why| match why {
                    ProcReadRefused::Gone => Errno::ESRCH,
                    ProcReadRefused::Denied => Errno::EPERM,
                },
            )?;
            match &checked.owner.person {
                Person::Left { .. } => {
                    if !checked.is_leader {
                        return Err(Errno::ESRCH);
                    }
                    Ok(ProcSyscall::Zombie)
                }
                Person::Lives { member, main, .. } => {
                    let nth = checked.nth.unwrap_or(*main);
                    let Some(its) = member.signals.proc_thread_syscall(at, nth) else {
                        return if checked.is_leader {
                            Ok(ProcSyscall::Zombie)
                        } else {
                            Err(Errno::ESRCH)
                        };
                    };
                    if checked.tid == asker_tid {
                        return Ok(ProcSyscall::Waiting(call));
                    }
                    if wrong!(ProcSyscallAlwaysRunning) {
                        return Ok(ProcSyscall::Running);
                    }
                    Ok(its)
                }
                Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => Err(Errno::ESRCH),
            }
        })
    }

    /// Single-hold lookup of `target`'s executable path for `/proc/<pid>/exe`
    /// under `FamilyL -> SignalsL -> ObjectL`.
    ///
    /// Uses [`Self::proc_may_read`] first (refusing with `Denied` -> `EACCES`, even for an
    /// undumpable zombie or exited-leader process), then checks that the target thread itself
    /// still lives (once a process's first thread has ended while siblings live, `/proc/<pid>/exe`
    /// returns `Gone` -> `ENOENT`), and finally returns the process's `ExePath`.
    pub(crate) fn proc_exe(
        &self,
        at: &mut At<'_, Drain>,
        target: ProcNamed,
        asker_pid: Option<Pid>,
    ) -> Result<ExePath<S>, ProcReadRefused> {
        self.known.with(at, |known, at| {
            let checked = known.check_named(target).ok_or(ProcReadRefused::Gone)?;
            let about = Self::proc_may_read(at, &checked, asker_pid, ProcLook::Exe)?;
            if !wrong!(ProcExeIgnoresExitedLeader)
                && let Person::Lives { member, main, .. } = &checked.owner.person
            {
                let nth = checked.nth.unwrap_or(*main);
                if !member.signals.thread_is_alive(at, nth) {
                    return Err(ProcReadRefused::Gone);
                }
            }
            about.exe(at).ok_or(ProcReadRefused::Gone)
        })
    }

    /// Planted mistake `ProcLooksInTwoHolds` helper.
    ///
    /// Deliberately handles zombies (`Person::Left`) in Hold 1 so that a test of a pre-existing
    /// zombie passes; only a process that exits *between* Hold 1 (`FamilyL`) and Hold 2
    /// (`SignalsL`) exposes the race.
    #[inline(never)]
    fn proc_stat_two_holds(&self, at: &mut At<'_, Drain>, target: ProcNamed) -> Option<ProcStat> {
        enum First<S: Sys> {
            Zombie(ProcStat),
            Living(Ref<Member<S>>, Option<Pid>, Belongs, Tid, Nth, Nth),
        }
        let first = self.known.with(at, |known, _| {
            let checked = known.check_named(target)?;
            match &checked.owner.person {
                Person::Left {
                    parent,
                    belongs,
                    name,
                    ..
                } => {
                    if !checked.is_leader {
                        return None;
                    }
                    Some(First::Zombie(ProcStat {
                        tid: checked.tid,
                        name: *name,
                        state: ThreadState::Zombie,
                        ppid: *parent,
                        pgrp: belongs.group,
                        session: belongs.session,
                        num_threads: 1,
                    }))
                }
                Person::Lives {
                    member,
                    parent,
                    belongs,
                    main,
                    ..
                } => {
                    let nth = checked.nth.unwrap_or(*main);
                    Some(First::Living(
                        member.clone(),
                        *parent,
                        *belongs,
                        checked.tid,
                        nth,
                        *main,
                    ))
                }
                Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => None,
            }
        })?;
        let (member, parent, belongs, tid, nth, main) = match first {
            First::Zombie(z) => return Some(z),
            First::Living(member, parent, belongs, tid, nth, main) => {
                (member, parent, belongs, tid, nth, main)
            }
        };
        let ts = member.signals.proc_thread_stat(at, nth, main)?;
        let state = ThreadState::of_live(ts.state);
        Some(ProcStat {
            tid,
            name: ts.name,
            state,
            ppid: parent,
            pgrp: belongs.group,
            session: belongs.session,
            num_threads: ts.threads,
        })
    }

    /// Lists living and zombie processes >= `after` (with their births) in one bounded `FamilyL` hold.
    ///
    /// Bare: starting PID cursor mark.
    pub(crate) fn proc_list_processes(&self, at: &mut At<'_, Drain>, after: u64) -> ProcBatch {
        let mut batch = ProcBatch::empty();
        let start = u32::try_from(after)
            .ok()
            .and_then(Pid::new)
            .unwrap_or(Pid::FIRST);
        if after > u64::from(HIGHEST) {
            return batch;
        }
        self.known.with(at, |known, _| {
            let mut scanned = 0usize;
            let mut cursor = start;
            while scanned < PROC_SCAN_LIMIT && batch.len < batch.items.len() {
                let Some((pid, entry)) = known.people.starting_at(&cursor) else {
                    return;
                };
                scanned = scanned.saturating_add(1);
                let include = matches!(entry.person, Person::Lives { .. } | Person::Left { .. })
                    || (wrong!(ProcListsThreadsToo)
                        && matches!(entry.person, Person::Thread { .. }));
                if include
                    && let Some(birth) = entry.birth
                    && let Some(slot) = batch.items.get_mut(batch.len)
                {
                    *slot = ProcNamed::new(pid.get(), Birth::new(birth));
                    batch.len = batch.len.saturating_add(1);
                }
                let Some(next) = pid.after() else {
                    return;
                };
                cursor = next;
            }
            if known.people.starting_at(&cursor).is_some() {
                batch.next_mark = Some(u64::from(cursor.get()));
            }
        });
        batch
    }

    /// Lists threads of `parent`'s process >= `after` (with their births) in one bounded `FamilyL` hold.
    /// Returns `None` if `parent` no longer exists with its recorded birth.
    ///
    /// Bare: starting TID cursor mark.
    pub(crate) fn proc_list_tasks(
        &self,
        at: &mut At<'_, Drain>,
        parent: ProcNamed,
        after: u64,
    ) -> Option<ProcBatch> {
        let mut batch = ProcBatch::empty();
        let alive = self.known.with(at, |known, _| {
            let owner_pid = if wrong!(ATaskListIgnoresBirth) {
                let Some(nr) = Pid::new(parent.nr()) else {
                    return false;
                };
                let Some(entry) = known.people.get(&nr) else {
                    return false;
                };
                match entry.person {
                    Person::Lives { .. } | Person::Left { .. } => nr,
                    Person::Thread { of, .. } => of,
                    Person::Comes | Person::OnlyAName(_) => return false,
                }
            } else {
                let Some(checked) = known.check_named(parent) else {
                    return false;
                };
                checked.owner_pid
            };
            if after > u64::from(HIGHEST) {
                return true;
            }
            let start = u32::try_from(after)
                .ok()
                .and_then(Pid::new)
                .unwrap_or(Pid::FIRST);
            let mut scanned = 0usize;
            let mut cursor = start;
            let mut skipped_for_mistake = false;
            while scanned < PROC_SCAN_LIMIT && batch.len < batch.items.len() {
                let Some((nr, entry)) = known.people.starting_at(&cursor) else {
                    return true;
                };
                scanned = scanned.saturating_add(1);
                let belongs_here = *nr == owner_pid
                    || matches!(entry.person, Person::Thread { of, .. } if of == owner_pid);
                if belongs_here && let Some(birth) = entry.birth {
                    if wrong!(TaskListSkipsOnPortion) && after > 0 && !skipped_for_mistake {
                        skipped_for_mistake = true;
                    } else if let Some(slot) = batch.items.get_mut(batch.len) {
                        *slot = ProcNamed::new(nr.get(), Birth::new(birth));
                        batch.len = batch.len.saturating_add(1);
                    }
                }
                let Some(next) = nr.after() else {
                    return true;
                };
                cursor = next;
            }
            if known.people.starting_at(&cursor).is_some() {
                batch.next_mark = Some(u64::from(cursor.get()));
            }
            true
        });
        alive.then_some(batch)
    }
}

tests_beside!();
