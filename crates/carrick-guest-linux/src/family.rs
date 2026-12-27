//! One PID namespace: who is in it, who is whose parent, and how a parent hears of its child's end. pid_namespaces(7).
//!
//! It knows nothing of registers, of files or of a program's memory: `process.rs` has the calls. So the loom model `families`
//! in `carrick-kernel` can run this very file, by its path. Whatever this takes from its own crate comes through the first `use`,
//! and the model has something there that goes by the same name.
use super::{
    about::{About, EVERYBODY, Memory, OfTheMemory},
    fewer_in_the_model,
    signal::{self, FromAChild, Nth},
    tests_beside, wrong,
};
use carrick_arch::UserVa;
use carrick_kernel::{ForkReady, Forked, Process, SiblingReady, Sole};
use carrick_linux_abi::{
    AtItsParentsEnd, ChildNews, Errno, Group, Orphans, Pid, Sees, Session, Signal, Status, Tid,
    ToGroup, WaitOptions, Whom, Word,
};
use carrick_mem::{Map, NoMemory, Pool, Pooled, Ref, Row, Sys, Vacant};
use carrick_sync::{
    Alert, At, AtomU64, Current, Drain, Ended, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL,
    State, Top, Until,
};
use carrick_wire::{Count, InARow, check, low_half, must, stop};
use core::{iter, mem, ptr, sync::atomic::Ordering::Relaxed};

/// Where a kernel keeps its families.
pub(crate) struct Families<S: Sys> {
    families: Pool<Family<S>>,
    members: Pool<Member<S>>,
    abouts: Pool<About<S>>,
    memories: Pool<OfTheMemory<S>>,
}
impl<S: Sys> Families<S> {
    pub(crate) fn new() -> Self {
        Families {
            families: Pool::new::<S>(),
            members: Pool::new::<S>(),
            abouts: Pool::new::<S>(),
            memories: Pool::new::<S>(),
        }
    }
    /// A family of its own, for the first process of a container. Nobody finds that in there before it
    /// [begins](Member::begins), and if it never does, all of this just goes.
    pub(crate) fn first(&'static self, at: &mut At<'_, Top>) -> Result<Ref<Member<S>>, NoMemory> {
        let place = Vacant::new(at)?;
        let mut people = Map::new();
        people.insert(place, Pid::FIRST, Number::new());
        let known = Locked::new(Known {
            people,
            last: Pid::FIRST,
            want_orphans: 0,
            leaving: None,
        });
        let family = Ref::new(at, &self.families, Family { known })?;
        let signals = signal::OfProcess::new(at, signal::Whose::First)?;
        let memory = OfTheMemory::new(at, &self.memories, None)?;
        let about = Ref::new(at, &self.abouts, About::first(memory))?;
        self.member(at, family, Pid::FIRST, signals, about)
    }
    fn member(
        &'static self,
        at: &mut At<'_, Top>,
        family: Ref<Family<S>>,
        pid: Pid,
        signals: signal::OfProcess<S>,
        about: Ref<About<S>>,
    ) -> Result<Ref<Member<S>>, NoMemory> {
        let member = Member {
            all: self,
            family,
            pid,
            begins: Gate::new(MayBegin(true)),
            children: Gate::new(Children::new()),
            signals,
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
    /// So many want orphans, not counting the first process, which gets them in any case. This changes in the hold in which one of
    /// them says so or leaves.
    ///
    /// Bare: a count of processes.
    want_orphans: u32,
    /// Whoever is just leaving children behind.
    leaving: Option<Leaving<S>>,
}
impl<S: Sys> Law for Known<S> {
    /// Nobody waits for it: a parent waits for its own [`Children`].
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What has a number that is taken: a process, or one of its other threads, and a group and a session that a process has made. They can
/// outlive it, and then nobody else may be called so (#4694, fact 9). credentials(7) has all of them.
struct Number<S: Sys> {
    person: Person<S>,
    /// So many are in the group with this number, those that have ended too. Without any there is no such group.
    ///
    /// Bare: a count of processes.
    in_group: u32,
    /// The same for the session.
    ///
    /// Bare: a count of processes.
    in_session: u32,
}
impl<S: Sys> Number<S> {
    fn new() -> Self {
        Number {
            person: Person::Comes,
            in_group: 0,
            in_session: 0,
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
        /// The first thread's `PR_SET_PDEATHSIG` signal.
        at_its_parents_end: AtItsParentsEnd,
        /// Head of living children created by this thread (`older_of_creator` / `newer_of_creator` in `Children::all`).
        children_by_me: Option<Pid>,
    },
    /// It has ended, and nobody has waited for it. Its parent can still move it to another group, and everybody can still ask
    /// [about](About) it.
    Left {
        belongs: Belongs,
        about: Ref<About<S>>,
        #[cfg(carrick_planted)]
        robust_list: Word,
    },
    /// A thread of this process that isn't its first. It has a number like anybody else, its own robust list head, and its own `PR_SET_PDEATHSIG`.
    Thread {
        of: Pid,
        nth: Nth,
        robust_list: Word,
        at_its_parents_end: AtItsParentsEnd,
        children_by_me: Option<Pid>,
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
}
/// A child has ended, or has come here from another parent and had ended before that. Whoever sleeps in a wait looks again only
/// then, and only if it means this one. What sort of child it is doesn't count (Linux 6.12, x86-64).
#[derive(Clone, Copy)]
struct AnEnd {
    pid: Pid,
    group: Group,
}
impl Means {
    fn has(self, AnEnd { pid, group }: AnEnd) -> bool {
        match self {
            Means::One(one) => one == pid,
            Means::Group(its) => its == group || wrong!(AnyEndWillDo),
            Means::All => true,
        }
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
        self.thread == Tid::first_of(self.process)
    }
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
        self.people.insert(place, next, Number::new());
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
        let at_its_parents_end = if wrong!(AChildGetsItsParentsSignal) {
            parent
                .and_then(|parent| self.people.get(&parent))
                .and_then(|number| match number.person {
                    Person::Lives {
                        at_its_parents_end, ..
                    }
                    | Person::Thread {
                        at_its_parents_end, ..
                    } => Some(at_its_parents_end),
                    Person::Comes | Person::Left { .. } | Person::OnlyAName(_) => None,
                })
                .unwrap_or(AtItsParentsEnd(None))
        } else {
            AtItsParentsEnd(None)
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
            at_its_parents_end,
            children_by_me: None,
        };
        self.one_more(belongs);
        belongs
    }
    /// Reads a thread's `PR_SET_PDEATHSIG` signal under `FamilyL`.
    fn at_its_parents_end(&self, who: Tid) -> AtItsParentsEnd {
        let Some(key) = Pid::new(who.get()) else {
            return AtItsParentsEnd(None);
        };
        match self.people.get(&key).map(|number| &number.person) {
            Some(
                Person::Lives {
                    at_its_parents_end, ..
                }
                | Person::Thread {
                    at_its_parents_end, ..
                },
            ) => *at_its_parents_end,
            Some(Person::Comes | Person::Left { .. } | Person::OnlyAName(_)) | None => {
                AtItsParentsEnd(None)
            }
        }
    }
    /// Sets a thread's `PR_SET_PDEATHSIG` signal under `FamilyL`.
    fn sets_at_its_parents_end(&mut self, who: Tid, to: AtItsParentsEnd) {
        let Some(key) = Pid::new(who.get()) else {
            return;
        };
        if let Some(
            Person::Lives {
                at_its_parents_end, ..
            }
            | Person::Thread {
                at_its_parents_end, ..
            },
        ) = self.people.get_mut(&key).map(|number| &mut number.person)
        {
            *at_its_parents_end = to;
        }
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
    /// Moves the robust list head and `PR_SET_PDEATHSIG` from a thread entry (`from`) to the
    /// process's own entry (`to`) when that thread takes over the process's number during `execve`
    /// (slice 4, 4.9).
    fn moves_on_exec(&mut self, from: Pid, to: Pid) {
        let Some(Person::Thread {
            robust_list,
            at_its_parents_end,
            children_by_me,
            ..
        }) = self.people.get_mut(&from).map(|number| &mut number.person)
        else {
            return;
        };
        let moved_list = mem::replace(robust_list, Word::ZERO);
        let moved_signal = mem::replace(at_its_parents_end, AtItsParentsEnd(None));
        let moved_children = children_by_me.take();
        if let Some(Person::Lives {
            robust_list,
            at_its_parents_end,
            children_by_me,
            ..
        }) = self.people.get_mut(&to).map(|number| &mut number.person)
        {
            *robust_list = moved_list;
            *at_its_parents_end = moved_signal;
            *children_by_me = moved_children;
        }
    }
    /// Returns the `children_by_me` head for `(creator, creator_tid)` inside `parent`.
    /// Checks `Person::Lives` first so children created by a sibling that later called `execve`
    /// resolve to the process leader's entry.
    fn creator_head_mut(
        &mut self,
        parent: Pid,
        creator: Nth,
        creator_tid: Pid,
    ) -> &mut Option<Pid> {
        let is_leader = matches!(
            self.people.get(&parent).map(|n| &n.person),
            Some(Person::Lives { main, .. }) if *main == creator
        );
        let key = if is_leader { parent } else { creator_tid };
        match self.people.get_mut(&key).map(|n| &mut n.person) {
            Some(Person::Lives { children_by_me, .. } | Person::Thread { children_by_me, .. }) => {
                children_by_me
            }
            _ => stop("a child's creator has gone while the child is still on its list"),
        }
    }
    fn creator_head(&self, parent: Pid, creator: Nth, creator_tid: Pid) -> Option<Pid> {
        let is_leader = matches!(
            self.people.get(&parent).map(|n| &n.person),
            Some(Person::Lives { main, .. }) if *main == creator
        );
        let key = if is_leader { parent } else { creator_tid };
        match self.people.get(&key).map(|n| &n.person) {
            Some(Person::Lives { children_by_me, .. } | Person::Thread { children_by_me, .. }) => {
                *children_by_me
            }
            _ => None,
        }
    }
    fn link_child(
        &mut self,
        at: &mut At<'_, FamilyL>,
        parent_pid: Pid,
        parent_children: &Gate<Children<S>, ObjectL, S>,
        child_pid: Pid,
        creator: Nth,
        creator_tid: Pid,
    ) {
        let old_head = self
            .creator_head_mut(parent_pid, creator, creator_tid)
            .replace(child_pid);
        parent_children.with(at, |all, _| {
            if let Some(child) = all.all.get_mut(&child_pid) {
                child.older_of_creator = None;
                child.newer_of_creator = old_head;
            }
            if let Some(next_pid) = old_head
                && let Some(next) = all.all.get_mut(&next_pid)
            {
                next.older_of_creator = Some(child_pid);
            }
        });
    }
    fn unlink_links(
        &mut self,
        at: &mut At<'_, FamilyL>,
        parent_pid: Pid,
        parent_children: &Gate<Children<S>, ObjectL, S>,
        creator: Nth,
        creator_tid: Pid,
        (prev, next): (Option<Pid>, Option<Pid>),
    ) {
        if let Some(prev_pid) = prev {
            parent_children.with(at, |all, _| {
                if let Some(prev_child) = all.all.get_mut(&prev_pid) {
                    prev_child.newer_of_creator = next;
                }
            });
        } else {
            *self.creator_head_mut(parent_pid, creator, creator_tid) = next;
        }
        if let Some(next_pid) = next {
            parent_children.with(at, |all, _| {
                if let Some(next_child) = all.all.get_mut(&next_pid) {
                    next_child.older_of_creator = prev;
                }
            });
        }
    }
    fn unlink_child(
        &mut self,
        at: &mut At<'_, FamilyL>,
        parent_pid: Pid,
        parent_children: &Gate<Children<S>, ObjectL, S>,
        child_pid: Pid,
        replacement: Creator,
    ) {
        let links = parent_children.with(at, |all, _| {
            let child = all.all.get_mut(&child_pid)?;
            let Creator::Thread { nth, tid } = mem::replace(&mut child.creator, replacement) else {
                return None;
            };
            let prev = child.older_of_creator.take();
            let next = child.newer_of_creator.take();
            Some((nth, tid, prev, next))
        });
        if let Some((nth, tid, prev, next)) = links {
            self.unlink_links(at, parent_pid, parent_children, nth, tid, (prev, next));
        }
    }
    fn unlink_detached_node(
        &mut self,
        at: &mut At<'_, FamilyL>,
        parent_pid: Pid,
        parent_children: &Gate<Children<S>, ObjectL, S>,
        child: &mut Child,
    ) {
        let Creator::Thread { nth, tid } = child.creator else {
            return;
        };
        let prev = child.older_of_creator.take();
        let next = child.newer_of_creator.take();
        self.unlink_links(at, parent_pid, parent_children, nth, tid, (prev, next));
    }
    fn detach_one_from_creator(
        &mut self,
        at: &mut At<'_, FamilyL>,
        parent_pid: Pid,
        parent_children: &Gate<Children<S>, ObjectL, S>,
        creator: Nth,
        creator_tid: Pid,
        replacement: Creator,
    ) -> Option<Pid> {
        let child_pid = self.creator_head(parent_pid, creator, creator_tid)?;
        self.unlink_child(at, parent_pid, parent_children, child_pid, replacement);
        Some(child_pid)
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
    fn forgets(&mut self, pid: Pid) -> Option<Person<S>> {
        let number = must(
            self.people.get_mut(&pid),
            "nobody is called so, and somebody is forgotten",
        );
        let Some(belongs) = number.person.belongs() else {
            let is_a_number = matches!(number.person, Person::Comes | Person::Thread { .. });
            check(is_a_number, "somebody is forgotten twice");
            return self.people.remove(&pid).map(|number| number.person);
        };
        let gone = mem::replace(&mut number.person, Person::OnlyAName(belongs.session));
        self.one_less(belongs);
        self.frees(pid);
        Some(gone)
    }
    /// This child never came: there was no memory for it, or its parent was killed or got a signal in the middle of the fork. The next
    /// one gets its number, if nobody has got a later one since.
    /// Linux takes the number last of all, so there a fork without memory leaves no gap. A program can tell by the next child.
    #[must_use]
    fn never_came(&mut self, pid: Pid) -> Option<Person<S>> {
        let before = pid.get().checked_sub(1).and_then(Pid::new);
        if let Some(before) = before.filter(|_| self.last == pid)
            && !wrong!(AFailedForkUsesUpItsNumber)
        {
            self.last = before
        }
        self.forgets(pid)
    }
    /// Its parent waits by groups, and a wait knows only what is in its own gate. So that one hears of it in this same hold.
    fn moves(&mut self, at: &mut At<'_, FamilyL>, who: Pid, parent: Option<Pid>, to: Belongs) {
        let person = self.people.get_mut(&who).map(|number| &mut number.person);
        let before = match person {
            Some(Person::Lives { belongs, .. } | Person::Left { belongs, .. }) => {
                mem::replace(belongs, to)
            }
            Some(Person::Comes | Person::Thread { .. } | Person::OnlyAName(_)) | None => {
                stop("somebody moves who isn't there")
            }
        };
        // In this order, or a group could be gone in between that it stays in.
        self.one_more(to);
        self.one_less(before);
        if let Some(parent) = parent.and_then(|parent| self.living(parent))
            && !wrong!(AParentKnowsTheOldGroup)
        {
            (parent.children).with(at, |all, _| all.moves(who, to.group))
        }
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
    /// It has ended, and its parent hears of that in this same hold. If its `heir` has got its children, that one finds them from now
    /// on. Drop what comes back once the lock is open.
    #[must_use]
    fn loses(
        &mut self,
        at: &mut At<'_, FamilyL>,
        pid: Pid,
        how: Status,
        heir: Option<Pid>,
        (budget, unfinished): (&mut signal::Budget, &mut Unfinished<S>),
    ) -> Person<S> {
        let person = &mut must(self.people.get_mut(&pid), "nobody knows who leaves").person;
        let (parent, belongs, about, the_rest, _kept_list) = match person {
            Person::Lives {
                parent,
                belongs,
                member,
                robust_list,
                ..
            } => {
                // Whoever is still here has ended, and nobody will wait for it: see `leaves_the_rest`.
                let the_rest = (member.children).with(at, |all, _| all.news_of_the_first());
                (
                    *parent,
                    *belongs,
                    member.about.clone(),
                    the_rest,
                    *robust_list,
                )
            }
            Person::Comes | Person::Thread { .. } | Person::Left { .. } | Person::OnlyAName(_) => {
                stop("a process leaves that isn't there")
            }
        };
        let wish = about.orphans(at);
        let left = Person::Left {
            belongs,
            about,
            #[cfg(carrick_planted)]
            robust_list: if wrong!(TheDeadKeepTheirList) {
                _kept_list
            } else {
                Word::ZERO
            },
        };
        let gone = mem::replace(person, left);
        if !wrong!(WhoHasLeftStillWants) {
            self.hears_a_wish(pid, wish, Orphans::GoOn)
        }
        let parent = parent.and_then(|parent| self.living(parent).cloned());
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
            && !parent.as_ref().is_some_and(|parent| is_the_heir(parent))
            && let Some(heir) = heir
        {
            let about = its_dead(heir, at);
            self.tell_heir(at, heir, about, budget, unfinished);
        }
        let stays = parent.as_ref().is_some_and(|parent| {
            let with_heirs = has_heirs && is_the_heir(parent);
            // Only an orphan's changes, and this one's parent lives.
            let own = parent.children.with(at, |all, _| all.at_its_end(pid));
            let own = own.or_else(|| wrong!(NoSignalIsSigchld).then_some(Signal::SIGCHLD));
            let about = ChildNews::new(pid, EVERYBODY, how);
            let mut sent = FromAChild::new(own, Some(about));
            // The orphans come first, as on real Linux, and one SIGCHLD is for all of them.
            if with_heirs
                && !wrong!(ItsOwnSignalHidesTheOrphans)
                && let Some(orphan) = its_dead(parent, at)
            {
                sent = sent.and_sigchld(orphan)
            }
            self.unlink_child(at, parent.pid, &parent.children, pid, Creator::None);
            let process = self.process(parent.pid);
            let (stays, rest) =
                (parent.signals).hears_of_a_child(at, process, sent, budget, |at, remains| {
                    let mut stays = false;
                    let ends = |all: &mut Children<S>| {
                        // In the same hold, or whoever waits there could find one without the others.
                        if with_heirs {
                            all.orphans_are_here()
                        }
                        stays = all.ends(pid, how, remains)
                    };
                    (parent.children).pulse(at, ends, Children::all_is_told);
                    stays
                });
            unfinished.parent = rest.map(|rest| (parent.clone(), rest));
            stays
        });
        if !stays {
            drop(self.forgets(pid))
        }
        gone
    }
    /// Tells a separate heir (not the dying process's parent) that orphans arrived.
    fn tell_heir(
        &self,
        at: &mut At<'_, FamilyL>,
        heir: &Ref<Member<S>>,
        about: Option<ChildNews>,
        budget: &mut signal::Budget,
        unfinished: &mut Unfinished<S>,
    ) {
        let process = self.process(heir.pid);
        let sent = about
            .map(|about| FromAChild::default().and_sigchld(about))
            .unwrap_or_default();
        let ((), rest) = heir
            .signals
            .hears_of_a_child(at, process, sent, budget, |at, _| {
                (heir.children).pulse(at, Children::orphans_are_here, Children::all_is_told)
            });
        unfinished.heir = rest.map(|rest| (heir.clone(), rest));
    }
    /// Its parent has ended, and it's just getting another one. If it wants a signal then, it gets that: PR_SET_PDEATHSIG(2const). It does
    /// what it would do if `kill` had sent it.
    ///
    /// On real Linux nobody can see that the parent has ended before all of its children have their signal, nor the other way round. The
    /// first is so here too, because a parent leaves after its last child has. Whoever could see the second comes after the whole end:
    /// see [`Known::knows_of_half_an_end`].
    fn hears_of_its_parents_end(
        &self,
        at: &mut At<'_, FamilyL>,
        who: Pid,
        budget: &mut signal::Budget,
    ) -> Option<Told<S>> {
        let child = self.living(who)?;
        let AtItsParentsEnd(signal) = self.at_its_parents_end(Tid::first_of(who));
        let signal = signal.filter(|_| !wrong!(ADeathIsNoSignal))?;
        let rest = (child.signals).hears_of_its_parent(at, self.process(who), signal, budget)?;
        Some((child.clone(), rest))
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
    child: Option<Told<S>>,
    /// It has got the children of whoever has left.
    heir: Option<Told<S>>,
    /// Its child has left. If it's the heir too, it hears of both here.
    parent: Option<Told<S>>,
}
impl<S: Sys> Unfinished<S> {
    const NOTHING: Self = Unfinished {
        child: None,
        heir: None,
        parent: None,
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
    fn finish<H: Level>(&mut self, at: &mut At<'_, H>, between: fn(&mut At<'_, H>)) {
        let Unfinished {
            child,
            heir,
            parent,
        } = &mut self.unfinished;
        for told in [child, heir, parent] {
            if let Some((member, rest)) = told.take()
                && rest.finishes(at, &member.signals, between).is_err()
            {
                // It should have stopped, and nobody has sent that with a call.
                S::count(Count::UnknownCall)
            }
        }
    }
}
impl<S: Sys> Known<S> {
    /// One step for `who`, which has ended and leaves its family. It says whether that was the last one. Each step is a hold of the
    /// lock, and between two of them the caller does what others want of its CPU.
    ///
    /// Whoever ends while another one is still [`Leaving`] does the next step for that one, and the next, until it's its own turn. So whoever
    /// has seen a part of an end can't end before the whole of it, and nor can anybody whom it tells or kills. On real Linux too an end is
    /// over before the next one begins. All of that needs the family's lock anyway, so it costs no time that anybody else could have used.
    fn leaves(&mut self, at: &mut At<'_, FamilyL>, who: &Member<S>, how: Status) -> AHold<S> {
        let mut hold = AHold::BEGINS;
        who.signals.are_over(at);
        let is_its = |leaving: &Leaving<S>| ptr::eq(&raw const *leaving.who, who);
        if !self.leaving.as_ref().is_some_and(is_its) {
            if !self.knows(who) {
                // Somebody else has done the rest.
                return hold;
            }
            let is_first = self.leaving.is_none();
            let has_children = !who.children.with(at, |all, _| all.is_empty());
            if !has_children && (is_first || wrong!(AnEndOvertakesAnother)) {
                let does = (&mut signal::Budget::of_one_hold(), &mut hold.unfinished);
                hold.gone.0 = Some(self.loses(at, who.pid, how, None, does));
                return hold;
            }
            if has_children && (is_first || wrong!(TwoLeaveAtOnce)) {
                let who = must(self.living(who.pid), "it lives").clone();
                let batches = who.children.with(at, |all, _| all.next.batch);
                self.leaving = Some(Leaving::new(who, how, batches))
            }
        }
        self.goes_on(at, who, &mut hold);
        hold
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
    /// What this thread wants to hear when its parent thread or process ends.
    ItsParent(Tid, AtItsParentsEnd),
}
/// Whether a leaving thread notifies its children (`PR_SET_PDEATHSIG`) or detaches them for process exit.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThreadExit {
    /// Sibling threads remain: notify each detached child with `PR_SET_PDEATHSIG`.
    Notify,
    /// Last thread of the process: detach into `Creator::ProcessEnding` so the parent process exit notifies them.
    ForProcess,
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
        does: (&mut signal::Budget, &mut Unfinished<S>),
    ) -> Option<Person<S>> {
        if let Heir::IsAbove(below) = self.heir {
            self.heir = known.looks_for_an_heir(at, below)
        }
        let heir = match self.heir {
            Heir::IsAbove(_) => return None,
            Heir::Is(_) if wrong!(OrphansAreNobodys) => None,
            Heir::Is(heir) => heir,
        };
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
        (budget, unfinished): (&mut signal::Budget, &mut Unfinished<S>),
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
                && let Some((pid, place, child)) =
                    (heir.children).with(at, |all, _| all.gives_a_dead_one_back())
            {
                // It has begun to ignore SIGCHLD in between.
                (self.who.children).with(at, |all, _| all.puts(place, pid, child));
                continue;
            }
            let one = (self.who.children).with(at, |all, _| match all.loses_first(Half::Living) {
                None if dead_stay => all.loses_first(Half::Over),
                living => living,
            });
            let Some((pid, place, mut child)) = one else {
                self.has_left = true;
                let heir = heir.map(|heir| heir.pid);
                let does = (budget, unfinished);
                return Some(known.loses(at, self.who.pid, self.how, heir, does));
            };
            known.unlink_detached_node(at, self.who.pid, &self.who.children, &mut child);
            match known.people.get_mut(&pid).map(|number| &mut number.person) {
                Some(Person::Lives { parent, .. }) => *parent = heir.map(|heir| heir.pid),
                Some(Person::Left { .. }) => {}
                Some(Person::Comes | Person::Thread { .. } | Person::OnlyAName(_)) | None => {
                    stop("a child that nobody knows")
                }
            }
            if let Some(heir) = heir
                && self.hand_to_heir(known, at, heir, (pid, place, child), (budget, unfinished))
            {
                return None;
            }
        }
        None
    }
    #[inline(never)]
    fn hand_to_heir(
        &self,
        known: &mut Known<S>,
        at: &mut At<'_, FamilyL>,
        heir: &Member<S>,
        (pid, place, child): (Pid, Place<S>, Child),
        (budget, unfinished): (&mut signal::Budget, &mut Unfinished<S>),
    ) -> bool {
        let notify = child.creator != Creator::None || wrong!(DeadCreatorsChildGetsItTwice);
        let is_living = matches!(child.life, Life::Lives);
        let heir_main = match known.people.get(&heir.pid).map(|n| &n.person) {
            Some(Person::Lives { main, .. }) => Some(*main),
            _ => None,
        };
        let from = (self.who.pid, self.batches);
        let heir_info = heir_main.map(|main| (main, heir.pid));
        (heir.children).with(at, |all, _| {
            all.gets_an_orphan(place, pid, child, from, heir_info)
        });
        if is_living && let Some(main) = heir_main {
            known.link_child(at, heir.pid, &heir.children, pid, main, heir.pid);
        }
        if wrong!(EachHasItsOwnBudget) {
            *budget = signal::Budget::of_one_hold()
        }
        if notify {
            unfinished.child = known.hears_of_its_parents_end(at, pid, budget);
        }
        if wrong!(ADeadOrphanIsHeardTooEarly) {
            let process = known.process(heir.pid);
            let sent = FromAChild::new(Some(Signal::SIGCHLD), None);
            let _ = (heir.signals).hears_of_a_child(at, process, sent, budget, |_, _| ());
        }
        unfinished.child.is_some()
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
            let Some((pid, _, Child { group, .. })) = one else {
                return;
            };
            drop(known.forgets(pid));
            if let Some(heir) = heir {
                if wrong!(EachOfTheRestIsHeard) {
                    let process = known.process(heir.pid);
                    let sent = FromAChild::new(Some(Signal::SIGCHLD), None);
                    let _ = (heir.signals).hears_of_a_child(
                        at,
                        process,
                        sent,
                        &mut signal::Budget::of_one_hold(),
                        |_, _| (),
                    );
                }
                let ended = Some(AnEnd { pid, group }).filter(|_| !wrong!(ADeadOrphanGoesUnheard));
                (heir.children).pulse(at, |all| all.ended = ended, Children::all_is_told)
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
    /// Whoever sends it a signal finds it in the family, so they are here.
    pub(crate) signals: signal::OfProcess<S>,
    /// The same goes for whoever asks about it.
    pub(crate) about: Ref<About<S>>,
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
    /// Which thread of the parent created this child (`PR_SET_PDEATHSIG`).
    creator: Nth,
    creator_tid: Pid,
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
}
/// Who a thread is: its place among its process's threads, which never changes, and the number that its program knows. That one changes
/// if the thread gets its process's name, in the same hold in which the family hears of it. Nobody else keeps it.
pub(crate) struct Called<S: Sys> {
    nth: Nth,
    /// Only the thread itself reads it, and only [`Member::gives_its_name_to`] writes it, for the thread that calls.
    number: S::U64,
}
impl<S: Sys> Called<S> {
    fn new(number: Pid, nth: Nth) -> Self {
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
    pub(crate) fn number(&self) -> Pid {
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
    /// Every number is taken.
    NoNumber,
    /// This process has a signal to take first.
    Signal,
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
    ) -> Result<Ref<OfTheMemory<S>>, NoMemory> {
        OfTheMemory::new(at, &self.all.memories, way_back)
    }
    /// `None` if that is outside the container, or has gone with it.
    ///
    /// One that wants a signal at its parent's end may have it already while that one is still leaving. Then this helps it to leave, and
    /// says who comes after it.
    pub(crate) fn parent(&self, at: &mut At<'_, Top>, tid: Tid) -> Option<Pid> {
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
            let may_know =
                known.at_its_parents_end(tid).0.is_some() && !wrong!(ItHasTheSignalAndTheParent);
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
    /// Which process and which thread this number names, dead or alive. `None` if nobody is called so.
    pub(crate) fn find(&self, at: &mut At<'_, Top>, who: Tid) -> Option<Who> {
        (self.family.known).with(at, |known, _| known.find(who))
    }
    /// The kernel thread for `who` if it is a living process or a sibling thread, `Some(None)` if
    /// it has ended without being waited for, or `None` if nobody has that number.
    pub(crate) fn thread(
        &self,
        at: &mut At<'_, Top>,
        who: Tid,
    ) -> Option<Option<Ref<carrick_kernel::Thread<S>>>> {
        (self.family.known).with(at, |known, at| {
            let found = known.find(who)?;
            match &known.people.get(&found.process)?.person {
                Person::Lives { member, .. } => {
                    let nth = found.nth?;
                    Some(member.signals.thread_of(at, nth))
                }
                Person::Left { .. } => Some(None),
                Person::Comes | Person::Thread { .. } | Person::OnlyAName(_) => None,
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
        self.family.known.with(at, |known, at| {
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
            let child = |all: &mut Children<S>, _: &mut At<'_, _>| all.one(who, Sees::All).copied();
            let child = self.children.with(at, child);
            let parent = if who == self.pid {
                known.stands_with(who).map(|parent| parent.pid)
            } else if child.is_some() || wrong!(AnybodyMovesAnybody) && known.belongs(who).is_some()
            {
                Some(self.pid)
            } else {
                return Err(Stays::NotMine);
            };
            let mine = must(known.belongs(self.pid), ASKS);
            let its = must(known.belongs(who), "a child that nobody knows");
            let one_session = its.session == mine.session || wrong!(AChildIsFetchedFromItsSession);
            let leads = its.session.maker() == who && !wrong!(ALeaderLeavesItsGroup);
            let group = to.group.unwrap_or(Group::made_by(who));
            let there = known.session_of(group);
            let is_there = group.maker() == who
                || there == Some(mine.session)
                || there.is_some() && wrong!(AGroupOfAnySessionWillDo);
            let is_another = who != self.pid
                && child.is_some_and(|child| child.is_another)
                && !wrong!(AnotherProgramIsMoved);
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
            known.moves(at, who, parent, Belongs { group, ..its });
            Ok(())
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
        self.family.known.with(at, |known, at| {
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
    pub(crate) fn reaches(
        &self,
        at: &mut At<'_, Top>,
        process: Option<Tid>,
        thread: Tid,
        act: impl FnOnce(&mut At<'_, FamilyL>, Who, Found<'_, S>),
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
                let Some(found) = known.found_one(who.process) else {
                    return false;
                };
                act(at, who, found);
                true
            });
        }
        (self.family.known).with(at, |known, at| {
            let Some(who) = known.find(thread).filter(|who| matches(*who)) else {
                return false;
            };
            let Some(found) = known.found_one(who.process) else {
                return false;
            };
            act(at, who, found);
            true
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
                Means::One(one) => {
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
    /// Sends `signal` to everybody whom this process means by `whom`, as `kill(2)` has it. Says whether anybody is there. It's an error if the
    /// signal would stop somebody, and the others have it all the same.
    ///
    /// The container may have very many processes, and each of them very many threads. So one hold has only so many looks for all of them
    /// ([`signal::Budget`]). It ends with the first process whose signal isn't finished. That one is finished then, whether it stays in the
    /// group or not, and the next hold goes on with the next number.
    pub(crate) fn send_to(
        &self,
        at: &mut At<'_, Top>,
        whom: Whom,
        signal: Option<Signal>,
        to: signal::To,
    ) -> Result<bool, signal::Unwritten> {
        let highest = must(Pid::new(HIGHEST), IS_A_NUMBER);
        let (mut anybody, mut sent) = (false, Ok(()));
        let mut means = None;
        loop {
            let hold = self.family.known.with(at, |known, at| {
                // Whom it means is what that was when the call began.
                let (first, last, group) = *means.get_or_insert_with(|| {
                    match Means::new(whom, || self.group_now(known)) {
                        Means::One(one) => {
                            let process = known.find(Tid::first_of(one));
                            let one = process.map_or(one, |who| who.process);
                            (one, one, None)
                        }
                        Means::Group(group) => (Pid::FIRST, highest, Some(group)),
                        Means::All => (Pid::FIRST, highest, None),
                    }
                });
                let mut budget = signal::Budget::of_one_hold();
                for (pid, person) in known.between(first, last) {
                    if budget.is_empty() {
                        return Some((pid, None));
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
                    let its = process.map(|process| &**process);
                    let told = (member.signals).is_told(at, its, (signal, to), &mut budget);
                    match told.map(|walk| signal::Rest::of(process, walk)) {
                        Ok(None) => {}
                        Ok(Some(rest)) => {
                            return pid.after().map(|next| (next, Some((member.clone(), rest))));
                        }
                        Err(why) => sent = Err(why),
                    }
                }
                None
            });
            let Some((next, told)) = hold else {
                break;
            };
            let is_the_last = told.is_some() && wrong!(AKillEndsWithALongOne);
            if let Some((member, rest)) = told {
                let done = rest.finishes(at, &member.signals, signal::others_go_first::<S>);
                sent = sent.and(done)
            }
            means = means.map(|(_, last, group)| (next, last, group));
            if is_the_last || means.is_some_and(|(next, last, _)| next > last) {
                break;
            }
            signal::others_go_first::<S>(at)
        }
        sent.map(|()| anybody)
    }
    /// Whether [`send_to`](Self::send_to) means this one: `group` if there is one, or else everybody.
    fn means_one<'a>(
        &self,
        known: &Known<S>,
        whom: Whom,
        group: Option<Group>,
        (pid, person): (Pid, &'a Person<S>),
    ) -> Option<Found<'a, S>> {
        let is_first = pid == Pid::FIRST && !wrong!(EverybodyIsTheFirstToo);
        let is_me = pid == self.pid && !wrong!(EverybodyIsMeToo);
        let is_left_out = whom == Whom::Everybody && (is_first || is_me);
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
        let gone = member.family.known.with(at, |known, _| {
            let still = known.living(member.pid)?;
            ptr::eq(&raw const **still, &raw const **member).then(|| known.forgets(member.pid))
        });
        drop(gone)
    }
    /// All that a child needs of its family. Nothing can run out after this. When it ends, it sends its parent `at_its_end`.
    pub(crate) fn expects(
        &self,
        at: &mut At<'_, Top>,
        caller: Nth,
        creator_tid: Pid,
        at_its_end: Option<Signal>,
        memory: Memory,
    ) -> Result<Unborn<S>, NoChild> {
        let (signals, held_back, sent_to_many) =
            self.signals.copy(at, caller)?.ok_or(NoChild::Signal)?;
        let first_place = Vacant::new(at)?;
        let about = (self.about).for_a_child(at, memory, &self.all.memories)?;
        let about = Ref::new(at, &self.all.abouts, about)?;
        let place = Place::new(at)?;
        let number = Vacant::new(at)?;
        let pid = (self.family.known).with(at, |known, _| known.takes_a_number(number));
        let pid = pid.ok_or(NoChild::NoNumber)?;
        signals.seed_first(at, first_place, held_back);
        match (self.all).member(at, self.family.clone(), pid, signals, about) {
            Ok(member) => Ok(Unborn {
                member,
                place,
                at_its_end,
                creator: caller,
                creator_tid,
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
    /// The rest of its fork has failed.
    pub(crate) fn never_comes(&self, at: &mut At<'_, Top>, child: Unborn<S>) {
        self.never_came(at, child.member.pid)
    }
    fn never_came(&self, at: &mut At<'_, Top>, pid: Pid) {
        drop((self.family.known).with(at, |known, _| known.never_came(pid)))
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
    ) -> Result<Pid, NotNow> {
        let Unborn {
            member,
            place,
            at_its_end,
            creator,
            creator_tid,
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
                (self.children).with(at, |all, _| {
                    all.gets(place, pid, at_its_end, group, creator, creator_tid)
                });
                known.link_child(at, self.pid, &self.children, pid, creator, creator_tid)
            });
            return Ok(pid);
        }
        let done = self.family.known.with(at, |known, at| {
            let forked = ready.commit(at, look)?;
            if has_to_begin && !wrong!(TheChildWritesTooLate) {
                forked.thread.post(at, BEGINS)
            }
            member.signals.runs_on(at, forked.thread);
            let Belongs { group, .. } = known.begins(member, Some(self.pid), Some(forked.process));
            self.children.with(at, |all, _| {
                all.gets(place, pid, at_its_end, group, creator, creator_tid)
            });
            known.link_child(at, self.pid, &self.children, pid, creator, creator_tid);
            Ok::<_, NotNow>(())
        });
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
        let signal_place = Vacant::new(at)?;
        let number = (self.family.known).with(at, |known, _| known.takes_a_number(place));
        let number = number.ok_or(NoChild::NoNumber)?;
        let nth = self.signals.expects_a_thread(at);
        let new = Newcomer {
            number,
            begins,
            signal_place,
            nth,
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
            let at_its_parents_end = if wrong!(AThreadGetsItsCreatorsSignal) {
                known.at_its_parents_end(Tid::first_of(self.pid))
            } else {
                AtItsParentsEnd(None)
            };
            let its = must(
                known.people.get_mut(&number),
                "a thread begins, and nobody has kept its number",
            );
            its.person = Person::Thread {
                of: self.pid,
                nth,
                robust_list: Word::ZERO,
                at_its_parents_end,
                children_by_me: None,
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
    /// beside it (`model/names.rs`).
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
        let place = wrong!(SignalsMoveWithAName).then(|| Vacant::new(at));
        let nth = its.nth;
        let has_forgotten = wrong!(TheNameComesInTwoHolds);
        if has_forgotten {
            let number = its.number();
            drop((self.family.known).with(at, |known, _| known.forgets(number)))
        }
        let before = (self.family.known).with(at, |known, _at| {
            let number = its.number();
            let person = known.people.get(&number).map(|number| &number.person);
            let is_another = matches!(person, Some(Person::Thread { of, nth: known, .. })
                if *of == self.pid && *known == nth);
            let is_checked = !has_forgotten && !wrong!(AnybodyGetsTheName);
            if !is_another && is_checked {
                return Err(NotAnother);
            }
            let own = known.people.get_mut(&self.pid);
            let own = own.map(|number| &mut number.person);
            let Some(Person::Lives { main, .. }) = own else {
                stop("a process that nobody knows has a new name")
            };
            if !wrong!(ANameStaysWithTheFirst) {
                *main = nth
            }
            #[cfg(carrick_planted)]
            if let Some(Ok(place)) = place {
                *main = Nth::FIRST;
                self.signals.move_to_the_first(_at, nth, place)
            }
            if !wrong!(AThreadKeepsItsOldNumber) {
                its.has_the_name_of(self.pid)
            }
            known.moves_on_exec(number, self.pid);
            let forgets = !has_forgotten && !wrong!(TheOldNumberStays);
            Ok(forgets.then(|| known.forgets(number)))
        });
        before.map(drop)
    }
    /// It's on its way out, and nobody finds it any more. Its signal state goes (passing on any process signals).
    /// If sibling threads remain, notifies up to `AT_ONCE` living children created by this thread (`PR_SET_PDEATHSIG`).
    /// Returns `None` when done (and forgets the thread's number); otherwise returns the [`ThreadExit`]
    /// mode to pass to [`thread_leaves`](Self::thread_leaves) after pausing.
    pub(crate) fn thread_goes(
        &self,
        at: &mut At<'_, Drain>,
        its: &Called<S>,
    ) -> Option<ThreadExit> {
        let mode = if self.signals.thread_goes(at, its.nth) {
            ThreadExit::Notify
        } else {
            ThreadExit::ForProcess
        };
        (!self.thread_step(at, its, mode)).then_some(mode)
    }
    /// Continues detaching (and notifying if `mode` is [`ThreadExit::Notify`]) remaining living children
    /// of a dying thread after a pause, forgetting its number once done.
    pub(crate) fn thread_leaves(
        &self,
        at: &mut At<'_, Drain>,
        its: &Called<S>,
        mode: ThreadExit,
    ) -> bool {
        self.thread_step(at, its, mode)
    }
    fn thread_step(&self, at: &mut At<'_, Drain>, its: &Called<S>, mode: ThreadExit) -> bool {
        let number = its.number();
        let (done, rest, gone) = (self.family.known).with(at, |known, at| {
            let mut rest = None;
            let mut done = true;
            let replacement = match mode {
                ThreadExit::Notify => Creator::None,
                ThreadExit::ForProcess => Creator::ProcessEnding,
            };
            let mut budget = signal::Budget::of_one_hold();
            for _ in 0..AT_ONCE {
                let Some(child) = known.detach_one_from_creator(
                    at,
                    self.pid,
                    &self.children,
                    its.nth,
                    number,
                    replacement,
                ) else {
                    break;
                };
                if mode == ThreadExit::Notify && !wrong!(AThreadsExitSendsNoSignal) {
                    rest = known.hears_of_its_parents_end(at, child, &mut budget);
                }
                if rest.is_some() {
                    done = false;
                    break;
                }
            }
            if done && known.creator_head(self.pid, its.nth, number).is_some() {
                done = false;
            }
            let gone = if done && number != self.pid && !wrong!(AThreadsNumberStaysTaken) {
                known.forgets(number)
            } else {
                None
            };
            (done, rest, gone)
        });
        let mut hold = AHold {
            is_done: done,
            gone: (gone, None),
            unfinished: Unfinished {
                child: rest,
                heir: None,
                parent: None,
            },
        };
        hold.finish(at, signal::goes_on_at_once);
        hold.is_done
    }
    /// The process has ended, and all its files are closed. Its children get another parent, and its own parent hears of it.
    ///
    /// This is one hold of the family's lock, which moves only so many children. Returns whether it has left. If not, the caller
    /// has to [pause](carrick_kernel::LastOut::pauses) before the next one.
    #[must_use = "until this says so, it hasn't left"]
    pub(crate) fn leaves(&self, at: &mut At<'_, Drain>, how: Status) -> bool {
        let known = &self.family.known;
        let mut hold = known.with(at, |known, at| known.leaves(at, self, how));
        hold.finish(at, signal::goes_on_at_once);
        hold.is_done
    }
    /// Whether orphans from below come here from now on: PR_SET_CHILD_SUBREAPER(2const).
    pub(crate) fn gets_orphans(&self, at: &mut At<'_, Top>, orphans: Orphans) {
        self.says(at, Says::Orphans(orphans))
    }
    /// It wants this signal when its parent thread or process ends: PR_SET_PDEATHSIG(2const).
    /// If that has ended already, nobody sends it one.
    pub(crate) fn hears_of_its_parent(
        &self,
        at: &mut At<'_, Top>,
        tid: Tid,
        signal: AtItsParentsEnd,
    ) {
        self.says(at, Says::ItsParent(tid, signal))
    }
    /// This thread's `PR_SET_PDEATHSIG` signal (`PR_GET_PDEATHSIG`).
    pub(crate) fn at_its_parents_end(&self, at: &mut At<'_, Top>, tid: Tid) -> AtItsParentsEnd {
        (self.family.known).with(at, |known, _| known.at_its_parents_end(tid))
    }
    /// It says something about itself that counts when somebody ends.
    ///
    /// On real Linux whoever ends leaves its children in one step. Here it may be in the middle of that. It goes by who wanted them at first,
    /// also if it's still looking for that one, and some of them may have had their signal. So this helps it to its end, and comes after it.
    fn says(&self, at: &mut At<'_, Top>, what: Says) {
        let halfway = match what {
            Says::Orphans(_) => wrong!(WantsOrphansHalfway),
            Says::ItsParent(_, _) => wrong!(WantsASignalHalfway),
        };
        self.helps_until(at, |known, at| {
            let looks = |leaving: &Leaving<S>| matches!(leaving.heir, Heir::IsAbove(_));
            let leaving = known.leaving.as_ref();
            let leaving = leaving.filter(|leaving| !(looks(leaving) && wrong!(AWishBesideALook)));
            if leaving.is_some() && !halfway {
                return None;
            }
            match what {
                Says::Orphans(orphans) => {
                    let before = self.about.sets_orphans(at, orphans);
                    known.hears_a_wish(self.pid, before, orphans)
                }
                Says::ItsParent(tid, signal) => known.sets_at_its_parents_end(tid, signal),
            }
            Some(())
        })
    }
    /// Whoever is just leaving has left after this. It does nothing for those who begin later.
    fn helps_whoever_leaves(&self, at: &mut At<'_, Top>) {
        let mut whom = None;
        self.helps_until(at, |known, _| {
            let has_helped = whom.is_some();
            let its = known.leaving.as_ref().map(|leaving| leaving.who.pid);
            let is_over = its.is_none_or(|its| *whom.get_or_insert(its) != its);
            (is_over || has_helped && wrong!(AWaitHelpsOnce)).then_some(())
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
    pub(crate) fn waits(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        wants: Wants,
    ) -> Result<Got, Ended> {
        let Wants { whom, how } = wants;
        let own = || (self.family.known).with(at, |known, _| self.group_now(known));
        let whom = Means::new(whom, own);
        let wants = Wants { whom, how };
        let mut has_helped = wrong!(AWaitSeesHalfAnEnd);
        let got = loop {
            let begins = |all: &mut Children<S>, _: &mut At<'_, _>| all.can_sleep(&wants);
            // A signal ends this. Whoever makes the call asks once more then, as one that begins now: Linux says "nobody" before EINTR.
            let until = signal::until_a_signal();
            if let Ok(got) = (self.children).wait_unless(at, me, wants, until, begins) {
                break got?;
            }
            let answer = |all: &mut Children<S>, _: &mut At<'_, _>| all.answers(&wants);
            let known = &self.family.known;
            let (got, half) = if wrong!(AnswersBesideTheFamily) {
                (self.children.with(at, answer), false)
            } else {
                known.with(at, |known, at| {
                    let half = known.knows_of_half_an_end(self.pid);
                    (self.children.with(at, answer), half)
                })
            };
            let nothing = matches!(got, Some(Got::NotYet | Got::Nobody));
            if nothing && half && !has_helped {
                has_helped = true;
                self.helps_whoever_leaves(at);
                continue;
            }
            if let Some(got) = got {
                break got;
            }
            // There is somebody by now.
        };
        if let Got::Child(pid, _) = got
            && !how.only_looks()
            && !wrong!(NumberStaysTaken)
        {
            self.forgets(at, pid)
        }
        Ok(got)
    }
    /// The number is free again.
    fn forgets(&self, at: &mut At<'_, Top>, pid: Pid) {
        drop((self.family.known).with(at, |known, _| known.forgets(pid)))
    }
}

/// A process's own children, until it has waited for them.
struct Children<S: Sys> {
    all: Map<Pid, Child, S>,
    /// The same ones, each in two places: among all of them, and among those of its group. So nobody looks at all of them to find
    /// the one whose turn it is.
    row: Map<Stand, Pid, S>,
    /// Whose turn is next.
    next: Turn,
    /// Whoever came before this turn came before this parent last became another program.
    since: Turn,
    /// Another parent is just leaving it these. Until it has left, they are here for nobody.
    coming: Option<Coming>,
    /// Only while it is told, in one hold of the gate: this one has ended. Whoever sleeps in a wait for it looks again.
    ended: Option<AnEnd>,
    /// The same with those that were [`coming`](Children::coming), for whoever waits for one of them that has ended.
    came_in: Option<Coming>,
    #[cfg(carrick_planted)]
    planted: planted::Unseen,
}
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
/// When a child came to its parent.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Turn {
    batch: Batch,
    /// So many had come before it. For an orphan, to its first parent.
    ///
    /// Bare: a count of children.
    before: u64,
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
    /// The first one in a batch.
    fn first_in(batch: Batch) -> Turn {
        Turn { batch, before: 0 }
    }
    const FIRST: Turn = Turn {
        batch: Batch::FIRST,
        before: 0,
    };
}
#[derive(Clone, Copy)]
struct Child {
    turn: Turn,
    life: Life,
    /// The signal that its parent gets when it ends.
    at_its_end: Option<Signal>,
    /// The same as in [`Belongs`]. A wait looks only at what is in its own gate, so it's here too.
    group: Group,
    /// It has become another program since its fork.
    is_another: bool,
    /// Who still owes `PR_SET_PDEATHSIG` for this child.
    creator: Creator,
    /// Intrusive doubly-linked list of living children created by the same thread (under `FamilyL`).
    older_of_creator: Option<Pid>,
    newer_of_creator: Option<Pid>,
}
/// Who still owes `PR_SET_PDEATHSIG` for a child.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Creator {
    /// Already notified (or dead): do not send `PR_SET_PDEATHSIG` again.
    None,
    /// Linked on the creator thread's `children_by_me` list.
    Thread { nth: Nth, tid: Pid },
    /// Detached by the last exiting thread so its TID can be forgotten immediately;
    /// still owes `PR_SET_PDEATHSIG` when the parent process exits.
    ProcessEnding,
}
#[derive(Clone, Copy)]
enum Life {
    Lives,
    Over(Status),
}
/// Where a child stands in its parent's row. Those that have ended stand apart from the others, and those that a plain wait
/// doesn't see apart from those that it does. So a wait finds the one that it takes without looking at any other. Among them it
/// takes the one that came first, whichever ended first, as on real Linux (#4694).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Stand {
    /// `None` is the row of all children.
    group: Option<Group>,
    half: Half,
    sort: Sort,
    turn: Turn,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Half {
    Over,
    Living,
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
            Life::Lives => Half::Living,
        };
        [None, Some(self.group)].map(|group| Stand {
            group,
            half,
            sort: self.sort(),
            turn: self.turn,
        })
    }
    fn sort(&self) -> Sort {
        match self.at_its_end {
            Some(Signal::SIGCHLD) => Sort::Ordinary,
            _ => Sort::Clone,
        }
    }
    /// An orphan is an ordinary child of its new parent, whatever its first one asked for (#4694).
    fn of_another(mut self, heir_info: Option<(Nth, Pid)>) -> Child {
        if wrong!(AnOrphanIsTheOldProgram) {
            self.is_another = false
        }
        self.creator = match (self.life, heir_info) {
            (Life::Lives, Some((nth, tid))) => Creator::Thread { nth, tid },
            _ => Creator::None,
        };
        self.older_of_creator = None;
        self.newer_of_creator = None;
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
    fn new(at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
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
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Got {
    Child(Pid, Status),
    /// There are some, and none has ended. Only whoever doesn't want to wait hears that.
    NotYet,
    /// No child of its could ever be the one.
    Nobody,
}
impl<S: Sys> Children<S> {
    const fn new() -> Self {
        Children {
            all: Map::new(),
            row: Map::new(),
            next: Turn::FIRST,
            since: Turn::FIRST,
            coming: None,
            ended: None,
            came_in: None,
            #[cfg(carrick_planted)]
            planted: planted::Unseen::new(),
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
        heir_info: Option<(Nth, Pid)>,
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
        self.puts(place, pid, Child { turn, ..child }.of_another(heir_info))
    }
    /// Their first parent has left.
    fn orphans_are_here(&mut self) {
        if let Some(orphans) = self.coming.take() {
            self.next.batch = orphans.ends;
            self.came_in = Some(orphans).filter(|_| !wrong!(ADeadOrphanComesUnheard))
        }
    }
    fn all_is_told(&mut self) {
        (self.ended, self.came_in) = (None, None)
    }
    /// The first of these orphans that has ended, or of those among them that are in this group.
    fn dead_one_of(&self, orphans: Coming, group: Option<Group>) -> Option<Pid> {
        let begin = Stand {
            group,
            half: Half::Over,
            sort: Sort::Ordinary,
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
    fn news_of(&self, pid: Pid) -> Option<ChildNews> {
        match self.all.get(&pid)?.life {
            Life::Over(how) => Some(ChildNews::new(pid, EVERYBODY, how)),
            Life::Lives => None,
        }
    }
    /// The same about the first of those that have ended.
    fn news_of_the_first(&self) -> Option<ChildNews> {
        self.news_of(self.first(None, Half::Over, Sees::All)?)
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
        self.next.before = must(turn.before.checked_add(1), "2^64 children");
        match self.coming {
            Some(orphans) if wrong!(AForkMeanwhileComesLast) => Turn {
                batch: orphans.ends,
                ..turn
            },
            _ => turn,
        }
    }
    /// It is new, and comes to the end of the row.
    fn gets(
        &mut self,
        place: Place<S>,
        pid: Pid,
        at_its_end: Option<Signal>,
        group: Group,
        creator: Nth,
        creator_tid: Pid,
    ) {
        let child = Child {
            turn: self.next_turn(),
            life: Life::Lives,
            at_its_end,
            group,
            is_another: false,
            creator: Creator::Thread {
                nth: creator,
                tid: creator_tid,
            },
            older_of_creator: None,
            newer_of_creator: None,
        };
        self.puts(place, pid, child)
    }
    fn puts(&mut self, place: Place<S>, pid: Pid, child: Child) {
        let turn = if wrong!(ARowGoesByTheNumbers) {
            Turn {
                before: pid.get().into(),
                ..Turn::FIRST
            }
        } else {
            child.turn
        };
        let child = Child { turn, ..child };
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
        self.since = self.next
    }
    fn loses(&mut self, pid: Pid) -> Option<(Place<S>, Child)> {
        let (number, child) = self.all.take(&pid)?;
        let stands = (child.stands()).map(|stand| {
            let (room, _) = must(self.row.take(&stand), NOT_IN_THE_ROW);
            room
        });
        Some((Place { number, stands }, child))
    }
    /// The first ordinary one in this half of the row, or else one of the others.
    fn loses_first(&mut self, half: Half) -> Option<(Pid, Place<S>, Child)> {
        let begin = Stand {
            group: None,
            half,
            sort: Sort::Ordinary,
            turn: Turn::FIRST,
        };
        let (stand, &pid) = self.row.starting_at(&begin)?;
        (stand.group.is_none() && stand.half == half).then_some(())?;
        let (place, child) = must(self.loses(pid), NOT_IN_THE_ROW);
        Some((pid, place, child))
    }
    /// The signal that this one sends when it ends.
    fn at_its_end(&self, pid: Pid) -> Option<Signal> {
        self.sent_by(self.all.get(&pid)?)
    }
    /// SIGCHLD if this parent has become another program since the child came: see [`begins_again`](Member::begins_again).
    fn sent_by(&self, child: &Child) -> Option<Signal> {
        let is_older = child.turn < self.since || wrong!(EveryChildIsAnOldOne);
        if is_older && !wrong!(TheOldOnesSendTheSame) {
            Some(Signal::SIGCHLD)
        } else {
            child.at_its_end
        }
    }
    /// Says whether it stays, for somebody to wait for. If this parent ignores its children, there never was a status. Whoever
    /// sleeps in a wait for it looks again now: see [`ended`](Children::ended).
    #[must_use]
    fn ends(&mut self, pid: Pid, how: Status, remains: Remains) -> bool {
        #[cfg(carrick_planted)]
        if wrong!(AnEndIsntSeen) {
            self.planted.one_more_ends()
        }
        const NOT_ITS: &str = "a child ends that isn't its parent's";
        let (place, child) = must(self.loses(pid), NOT_ITS);
        let ended = AnEnd {
            pid,
            group: child.group,
        };
        self.ended = Some(ended);
        let sent = if wrong!(TheOldOnesArentIgnored) {
            child.at_its_end
        } else {
            self.sent_by(&child)
        };
        let counts = sent == Some(Signal::SIGCHLD) || wrong!(AnySignalIsIgnored);
        if remains == Remains::Nothing && counts && !wrong!(IgnoredChildStays) {
            if wrong!(AnIgnoredEndIsUnheard) {
                self.ended = None
            }
            return false;
        }
        let turn = if wrong!(WhoeverEndsFirstIsFirst) {
            self.next_turn()
        } else {
            child.turn
        };
        let life = Life::Over(how);
        self.puts(
            place,
            pid,
            Child {
                turn,
                life,
                creator: Creator::None,
                older_of_creator: None,
                newer_of_creator: None,
                ..child
            },
        );
        true
    }
    /// The first one in this half of the row, or of a group's, among those that a wait sees.
    fn first(&self, group: Option<Group>, half: Half, sees: Sees) -> Option<Pid> {
        let of = |sort| {
            let begin = Stand {
                group,
                half,
                sort,
                turn: Turn::FIRST,
            };
            let (&stand, &pid) = self.row.starting_at(&begin)?;
            let turn = stand.turn;
            // Those that are still coming stand behind all others.
            let is_one = Stand { turn, ..begin } == stand && self.is_here(turn);
            is_one.then_some((turn, pid))
        };
        let (ordinary, clone) = match sees {
            Sees::Ordinary => (of(Sort::Ordinary), None),
            Sees::Clones if wrong!(ClonesAreAll) => (of(Sort::Ordinary), of(Sort::Clone)),
            Sees::Clones => (None, of(Sort::Clone)),
            Sees::All => (of(Sort::Ordinary), of(Sort::Clone)),
        };
        let first = ordinary.into_iter().chain(clone).min();
        first.map(|(_, pid)| pid)
    }
    /// The child with this number, if it's here for anybody, and if a wait sees it.
    fn one(&self, pid: Pid, sees: Sees) -> Option<&Child> {
        let seen = |child: &&Child| match sees {
            Sees::Ordinary => child.sort() == Sort::Ordinary,
            Sees::Clones => child.sort() == Sort::Clone || wrong!(ClonesAreAll),
            Sees::All => true,
        };
        let is_here = |child: &&Child| self.is_here(child.turn);
        self.all.get(&pid).filter(is_here).filter(seen)
    }
    /// The first of those that are meant and have ended. Whoever waits only for a child that stops never finds one here.
    fn over(&self, wants: &Wants<Means>) -> Option<(Pid, Status)> {
        let not_for_ends = !wants.how.for_ends() && !wrong!(AnEndIsAStop);
        if not_for_ends || self.coming.is_some() && wrong!(WaitsStandStillMeanwhile) {
            return None;
        }
        let sees = wants.how.sees();
        let pid = match wants.whom {
            Means::One(pid) => pid,
            Means::Group(group) => self.first(Some(group), Half::Over, sees)?,
            Means::All => self.first(None, Half::Over, sees)?,
        };
        match self.one(pid, sees)?.life {
            Life::Over(how) => Some((pid, how)),
            Life::Lives => None,
        }
    }
    /// Whether any of its children could still be the one.
    fn has(&self, wants: &Wants<Means>) -> bool {
        let sees = wants.how.sees();
        let lives = match wants.whom {
            Means::One(pid) => {
                let child = self.one(pid, sees);
                child.is_some_and(|child| matches!(child.life, Life::Lives))
            }
            Means::Group(group) => self.first(Some(group), Half::Living, sees).is_some(),
            Means::All => self.first(None, Half::Living, sees).is_some(),
        };
        lives || self.over(wants).is_some()
    }
}
const ASKS: &str = "a process that nobody knows asks";
const NOT_IN_THE_ROW: &str = "a child isn't in its parent's row, or only there";
impl<S: Sys> State for Children<S> {
    type Shared = ();
    type Want = Wants<Means>;
    type Got = Got;
    const NAME: &'static str = "the end of a child";
    /// For whoever sleeps already: whether one that it means has ended.
    ///
    /// If none of them stays, it hears so when one of them ends, and at no other time. So if the last one goes to another group, it
    /// sleeps on: that one may come back, or another one may come (Linux 6.12, x86-64). A new wait hears at once that nobody is
    /// there: see [`Children::can_sleep`].
    fn ready(&self, _: &(), wants: &Wants<Means>) -> bool {
        #[cfg(carrick_planted)]
        if self.planted.looks_away() {
            return false;
        }
        let one_of = |orphans| match wants.whom {
            // Whoever sleeps in a wait for one child has it already.
            Means::One(_) => None,
            Means::Group(group) => self.dead_one_of(orphans, Some(group)),
            Means::All => self.dead_one_of(orphans, None),
        };
        let one_has = self.ended.is_some_and(|ended| wants.whom.has(ended))
            || self.came_in.and_then(one_of).is_some()
            || wrong!(WhoeverLeavesIsGone);
        self.over(wants).is_some() || one_has && self.has_nobody(wants)
    }
    fn take(&mut self, _: &(), wants: &Wants<Means>) -> Got {
        let whom = if wrong!(AnyChildWillDo) {
            Means::All
        } else {
            wants.whom
        };
        let Some((pid, how)) = self.over(&Wants { whom, ..*wants }) else {
            return Got::Nobody;
        };
        if !wants.how.only_looks() || wrong!(ALookTakes) {
            drop(self.loses(pid))
        }
        #[cfg(carrick_planted)]
        let how = planted::may_swap(self, how);
        Got::Child(pid, how)
    }
}
/// A wait can't sleep, or it needs the family's lock to say so.
struct CantSleep;
impl<S: Sys> Children<S> {
    fn has_nobody(&self, wants: &Wants<Means>) -> bool {
        !self.has(wants) || wrong!(LivingIsNobody)
    }
    /// A wait begins. It may take one that has ended, or sleep if one of those that it means still lives.
    fn can_sleep(&self, wants: &Wants<Means>) -> Result<(), CantSleep> {
        let at_once = wants.how.at_once() && !wrong!(AtOnceWaits);
        let nobody = self.has_nobody(wants) && !wrong!(NobodyIsForgotten);
        let may = self.over(wants).is_some() || !at_once && !nobody;
        may.then_some(()).ok_or(CantSleep)
    }
    /// What a new wait hears. `None` if it has to sleep.
    fn answers(&mut self, wants: &Wants<Means>) -> Option<Got> {
        match self.can_sleep(wants) {
            Ok(()) => self.over(wants).is_some().then(|| self.take(&(), wants)),
            Err(CantSleep) if self.has_nobody(wants) => Some(Got::Nobody),
            Err(CantSleep) => Some(Got::NotYet),
        }
    }
}
/// What only planted mistakes need.
#[cfg(carrick_planted)]
mod planted {
    use super::*;
    use core::{cell::Cell, mem::ManuallyDrop};

    /// Whoever looks next after every eighth end doesn't see it.
    pub(super) struct Unseen {
        /// Bare: a count of ends.
        ends: u32,
        now: Cell<bool>,
    }
    impl Unseen {
        pub(super) const fn new() -> Self {
            Unseen {
                ends: 0,
                now: Cell::new(false),
            }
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
    pub(super) fn may_swap<S: Sys>(all: &mut Children<S>, how: Status) -> Status {
        let next = all.first(None, Half::Over, Sees::All);
        let next = next.filter(|_| wrong!(TwoSwapTheirEnds));
        let Some(next) = next.and_then(|next| all.all.get_mut(&next)) else {
            return how;
        };
        match mem::replace(&mut next.life, Life::Over(how)) {
            Life::Over(its) => its,
            Life::Lives => stop("it is over"),
        }
    }
    /// Whoever has ended is never given back.
    pub(super) fn stays<S: Sys>(gone: &Person<S>) {
        if let Person::Lives { member, .. } = gone {
            let _for_ever = ManuallyDrop::new(member.clone());
        }
    }
}

tests_beside!();
