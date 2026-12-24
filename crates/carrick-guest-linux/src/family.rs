//! One PID namespace: who is in it, who is whose parent, and how a parent hears of its child's end. pid_namespaces(7).
//!
//! It knows nothing of registers, of files or of a program's memory: `process.rs` has the calls. So the model `families`
//! in `carrick-kernel` can run this very file.
use crate::signal;
use carrick_kernel::{ForkReady, Forked};
use carrick_linux_abi::{
    Group, Pid, Sees, Session, Signal, Status, Tid, ToGroup, WaitOptions, Whom,
};
use carrick_mem::{Map, NoMemory, Pool, Pooled, Ref, Sys, Vacant};
use carrick_sync::{
    At, Current, Drain, Ended, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top,
};
use carrick_wire::{check, must, stop, wrong};
use core::{iter, mem, ptr};

/// Where a kernel keeps its families.
pub(crate) struct Families<S: Sys> {
    families: Pool<Family<S>>,
    members: Pool<Member<S>>,
}
impl<S: Sys> Families<S> {
    pub(crate) fn new() -> Self {
        Families {
            families: Pool::new::<S>(),
            members: Pool::new::<S>(),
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
        });
        let family = Ref::new(at, &self.families, Family { known })?;
        let signals = signal::OfProcess::new(at, signal::Whose::First)?;
        self.member(at, family, Pid::FIRST, signals)
    }
    fn member(
        &'static self,
        at: &mut At<'_, Top>,
        family: Ref<Family<S>>,
        pid: Pid,
        signals: signal::OfProcess<S>,
    ) -> Result<Ref<Member<S>>, NoMemory> {
        let member = Member {
            all: self,
            family,
            pid,
            children: Gate::new(Children::new()),
            signals,
        };
        Ref::new(at, &self.members, member)
    }
}

/// Who is known by which number. Everything that ties processes together changes under this one lock.
pub(crate) struct Family<S: Sys> {
    known: Locked<Known<S>, FamilyL, S>,
}
impl<S: Sys> Pooled for Family<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let (never_began, left) = (self.known).with(at, |known, _| {
            // Its launch has failed before it could begin, so nobody was there to forget its number.
            let never_began = match known.people.get(&Pid::FIRST).map(|number| &number.person) {
                Some(Person::Comes) => !wrong!(WhoNeverBeganStays),
                Some(Person::Lives { .. } | Person::Left(_) | Person::OnlyAName(_)) => {
                    wrong!(ALivingFirstJustGoes)
                }
                None => false,
            };
            let never_began = never_began.then(|| known.people.remove(&Pid::FIRST));
            let left = known.people.starting_at(&Pid::FIRST).is_some();
            (never_began, left && !wrong!(AnyNumberJustGoes))
        });
        drop(never_began);
        check(
            !left,
            "a number is still taken, and the whole family has gone",
        )
    }
}
struct Known<S: Sys> {
    people: Map<Pid, Number<S>, S>,
    /// The number that was given out last.
    last: Pid,
}
impl<S: Sys> Law for Known<S> {
    /// Nobody waits for it: a parent waits for its own [`Children`].
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What has a number that is taken: a process, and a group and a session that it has made. They can outlive it, and then nobody
/// else may be called so (#4694, fact 9). credentials(7) has all three.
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
        /// What it runs on. `None` for the first process until it has a thread, and until then nobody else is there.
        runs: Option<Forked<S>>,
    },
    /// It has ended, and nobody has waited for it. Its parent can still move it to another group.
    Left(Belongs),
    /// Nobody is called so any more, but a group or a session still is. If it's a group, that is in this session: whoever has made
    /// it couldn't leave for another one while there was somebody in it.
    OnlyAName(Session),
}
impl<S: Sys> Person<S> {
    fn belongs(&self) -> Option<Belongs> {
        match self {
            Person::Lives { belongs, .. } | Person::Left(belongs) => Some(*belongs),
            Person::Comes | Person::OnlyAName(_) => None,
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
/// Why somebody stays where it belongs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stays {
    /// It's neither the caller nor a child of its: ESRCH.
    NotMine,
    /// EPERM
    NotAllowed,
}
/// One of those whom a call means, in the hold of the family's lock that has found it.
pub(crate) enum Found<'a, S: Sys> {
    /// It can't leave in this hold.
    Lives {
        member: &'a Ref<Member<S>>,
        /// To end it, or to tell its thread something. See [`Person::Lives`].
        runs: Option<&'a Forked<S>>,
    },
    /// It has ended, and nobody has waited for it. `kill` finds it all the same, and a signal does nothing to it: kill(2).
    Over,
}
/// So many children change their parent in one hold, because every other CPU may be waiting for the lock. [`Member::means`] is the
/// exception.
const AT_ONCE: usize = 16;
/// The highest number: proc_sys_kernel(5), `pid_max`.
const HIGHEST: u32 = 4_194_303;
/// The one that comes after it, as on real Linux (#4694). So the numbers below are given out only once.
const AND_THEN: u32 = 300;
const IS_A_NUMBER: &str = "a number is from 1 to the highest";

impl<S: Sys> Known<S> {
    /// The next one that nobody has, and no group and no session either. `None` if all are taken.
    fn takes_a_number(&mut self, place: Vacant<Pid, Number<S>, S>) -> Option<Pid> {
        let mut next = self.last;
        for _ in 0..HIGHEST {
            let after = next.get().saturating_add(1);
            let after = if after > HIGHEST { AND_THEN } else { after };
            next = must(Pid::new(after), IS_A_NUMBER);
            if self.people.get(&next).is_none() || wrong!(TwoHaveOneNumber) {
                self.people.insert(place, next, Number::new());
                self.last = next;
                return Some(next);
            }
        }
        None
    }
    /// It belongs wherever its parent does at this moment, and this says where. The first process begins a session.
    fn begins(
        &mut self,
        member: Ref<Member<S>>,
        parent: Option<Pid>,
        runs: Option<Forked<S>>,
    ) -> Belongs {
        let pid = member.pid;
        let belongs = match parent {
            Some(parent) => must(self.belongs(parent), "a parent isn't there"),
            None => Belongs::to_itself(pid),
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
            runs,
        };
        self.one_more(belongs);
        belongs
    }
    fn living(&self, who: Pid) -> Option<&Ref<Member<S>>> {
        match &self.people.get(&who)?.person {
            Person::Lives { member, .. } => Some(member),
            Person::Comes | Person::Left(_) | Person::OnlyAName(_) => None,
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
            Person::Comes | Person::Lives { .. } | Person::Left(_) => {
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
        let number = self.people.get_mut(&pid)?;
        let Some(belongs) = number.person.belongs() else {
            let comes = matches!(number.person, Person::Comes);
            check(comes, "nobody is called so, and somebody is forgotten");
            return self.people.remove(&pid).map(|number| number.person);
        };
        let gone = mem::replace(&mut number.person, Person::OnlyAName(belongs.session));
        self.one_less(belongs);
        self.frees(pid);
        Some(gone)
    }
    /// Its parent waits by groups, and a wait knows only what is in its own gate. So that one hears of it in this same hold.
    fn moves(&mut self, at: &mut At<'_, FamilyL>, who: Pid, parent: Option<Pid>, to: Belongs) {
        let person = self.people.get_mut(&who).map(|number| &mut number.person);
        let before = match person {
            Some(Person::Lives { belongs, .. } | Person::Left(belongs)) => {
                mem::replace(belongs, to)
            }
            Some(Person::Comes | Person::OnlyAName(_)) | None => {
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
    /// It has ended, and its parent hears of that in this same hold. Drop what comes back once the lock is open.
    #[must_use]
    fn loses(&mut self, at: &mut At<'_, FamilyL>, pid: Pid, how: Status) -> Person<S> {
        let person = &mut must(self.people.get_mut(&pid), "nobody knows who leaves").person;
        let (parent, belongs) = match person {
            Person::Lives {
                parent, belongs, ..
            } => (*parent, *belongs),
            Person::Comes | Person::Left(_) | Person::OnlyAName(_) => {
                stop("a process leaves that isn't there")
            }
        };
        let gone = mem::replace(person, Person::Left(belongs));
        let parent = parent.and_then(|parent| self.living(parent));
        let stays = parent.is_some_and(|parent| {
            // Only an orphan's changes, and this one's parent lives.
            let sends = parent.children.with(at, |all, _| all.at_its_end(pid));
            (parent.signals).hears_of_a_child(at, sends, |at, remains| {
                (parent.children).with(at, |all, _| all.ends(pid, how, remains))
            })
        });
        if !stays {
            drop(self.forgets(pid))
        }
        gone
    }
}

/// A process that has ended leaves its family. Its children go to the first process, dead or alive, in the order in which they
/// had come. If that has gone too, nobody will ever wait for them. If it ignores SIGCHLD, nobody will wait for those that have
/// ended already, and they go at once.
///
/// On real Linux all of this is one step, however many children it has. Here only so many change their parent in one hold.
/// So the first process gets nobody until this one has left as well, and all of them stand side by side in its row, whoever else
/// comes meanwhile: see [`Children::leaving`].
struct Leaving<'a, S: Sys> {
    who: &'a Member<S>,
    how: Status,
    /// The first process, once it has got one of them, and how many had come to it before that.
    heir: Option<(Ref<Member<S>>, Turn)>,
    /// Under a mistake: it has looked for its last child, in a hold of its own.
    #[cfg(carrick_planted)]
    looked: bool,
}
impl<'a, S: Sys> Leaving<'a, S> {
    fn new(who: &'a Member<S>, how: Status) -> Self {
        Leaving {
            who,
            how,
            heir: None,
            #[cfg(carrick_planted)]
            looked: false,
        }
    }
    /// Its own parent hears of its end, and then whoever waits may get its children too.
    fn goes(&mut self, known: &mut Known<S>, at: &mut At<'_, FamilyL>) -> Person<S> {
        let gone = known.loses(at, self.who.pid, self.how);
        if let Some((heir, _)) = self.heir.take() {
            heir.children.with(at, |all, _| all.one_has_left())
        }
        gone
    }
    /// One hold. If no child is left, the process leaves in this same hold, because until then somebody else may leave it one.
    /// Drop what comes back once the lock is open. `None` if there may be more children.
    #[must_use]
    fn goes_on(&mut self, known: &mut Known<S>, at: &mut At<'_, FamilyL>) -> Option<Person<S>> {
        #[cfg(carrick_planted)]
        if self.looked {
            return Some(self.goes(known, at));
        }
        let who = self.who;
        let is_first = who.pid == Pid::FIRST || wrong!(OrphansAreNobodys);
        // It may have gone since the last hold.
        let first = (!is_first).then_some(Pid::FIRST);
        let first = first.and_then(|first| known.living(first).cloned());
        for _ in 0..AT_ONCE {
            let Some((pid, place, child)) = who.children.with(at, |all, _| all.loses_one()) else {
                #[cfg(carrick_planted)]
                if wrong!(LeavesAfterItsLastLook) {
                    self.looked = true;
                    return None;
                }
                return Some(self.goes(known, at));
            };
            let person = known.people.get_mut(&pid).map(|number| &mut number.person);
            let stays = match (person, &first) {
                (Some(Person::Lives { parent, .. }), first) => {
                    *parent = first.as_ref().map(|first| first.pid);
                    if let Some(first) = first {
                        self.gives(at, first, (pid, place, child))
                    }
                    true
                }
                // Its new parent hears of it too, though it ended before (#4694, fact 13).
                (Some(Person::Left(_)), Some(first)) => {
                    let sends = (!wrong!(NobodyHearsOfADeadOrphan)).then_some(Signal::SIGCHLD);
                    first.signals.hears_of_a_child(at, sends, |at, remains| {
                        let stays = remains == Remains::Status || wrong!(IgnoredOrphanStays);
                        if stays {
                            self.gives(at, first, (pid, place, child))
                        }
                        stays
                    })
                }
                (Some(Person::Left(_)), None) => false,
                (Some(Person::Comes | Person::OnlyAName(_)) | None, _) => {
                    stop("a child that nobody knows")
                }
            };
            if !stays {
                drop(known.forgets(pid))
            }
        }
        None
    }
    /// The first process gets this child, dead or alive.
    fn gives<H: Level>(
        &mut self,
        at: &mut At<'_, H>,
        first: &Ref<Member<S>>,
        (pid, place, child): (Pid, Place<S>, Child),
    ) {
        let (_, before) = self.heir.get_or_insert_with(|| {
            let so_many = self.who.children.with(at, |all, _| all.came);
            let begin = |all: &mut Children<S>, _: &mut At<'_, _>| all.one_leaves(so_many);
            (first.clone(), first.children.with(at, begin))
        });
        let turn = before.and(child.turn);
        let child = Child { turn, ..child }.of_another();
        first.children.with(at, |all, _| {
            if wrong!(OrphansStandApart) {
                let turn = all.next_turn();
                return all.puts(place, pid, Child { turn, ..child });
            }
            all.puts(place, pid, child)
        })
    }
}

/// A process, as its family knows it: its number, and its own children.
///
/// The family keeps it from its fork until it has left, and it keeps the family. So whoever doesn't leave stays for ever.
pub(crate) struct Member<S: Sys> {
    all: &'static Families<S>,
    family: Ref<Family<S>>,
    pid: Pid,
    children: Gate<Children<S>, ObjectL, S>,
    /// Whoever sends it a signal finds it in the family, so they are here.
    pub(crate) signals: signal::OfProcess<S>,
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
}
impl<S: Sys> Unborn<S> {
    pub(crate) fn member(&self) -> &Ref<Member<S>> {
        &self.member
    }
}
/// Whose thread that is, if there is one with this number. Before slice 4 a process has only its first thread.
pub(crate) fn process_of(thread: Tid) -> Option<Pid> {
    Pid::new(thread.get()).filter(|process| Tid::first_of(*process) == thread)
}
/// Why a fork comes to nothing in its last step.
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
    /// `None` if that is outside the container, or has gone with it.
    pub(crate) fn parent<H: Level>(&self, at: &mut At<'_, H>) -> Option<Pid> {
        (self.family.known).with(at, |known, _| self.parent_now(known))
    }
    fn parent_now(&self, known: &Known<S>) -> Option<Pid> {
        match known.people.get(&self.pid).map(|number| &number.person) {
            Some(Person::Lives { parent, .. }) => *parent,
            Some(Person::Comes | Person::Left(_) | Person::OnlyAName(_)) | None => stop(ASKS),
        }
    }
    fn group_now(&self, known: &Known<S>) -> Group {
        must(known.belongs(self.pid), ASKS).group
    }
    /// The group and the session of whoever has this number, dead or alive: getpgid(2), getsid(2). `who` is `None` for this process.
    /// `None` comes back if nobody is called so.
    pub(crate) fn belongs(&self, at: &mut At<'_, Top>, who: Option<Tid>) -> Option<Belongs> {
        let who = who.map_or(Some(self.pid), process_of)?;
        (self.family.known).with(at, |known, _| known.belongs(who))
    }
    /// setpgid(2). A process moves itself or a child, also one that has ended. Both are in one session, and so is the group. That is
    /// there already, or it's the one that has the number of whoever moves. Whoever leads a session never leaves its group.
    ///
    /// Two rules that the page doesn't have, from Linux 6.12 (x86-64): whoever is no child is ESRCH even if the group is bad too,
    /// and a leader hears EPERM even if it wouldn't move at all.
    ///
    /// F5: a child that has done an `execve` is EACCES, after the look at its session and before the one at the group.
    pub(crate) fn moves(&self, at: &mut At<'_, Top>, to: ToGroup) -> Result<(), Stays> {
        let who = to.who.map_or(Some(self.pid), process_of);
        let who = who.ok_or(Stays::NotMine)?;
        self.family.known.with(at, |known, at| {
            let is_child = (self.children).with(at, |all, _| all.all.get(&who).is_some());
            let parent = if who == self.pid {
                self.parent_now(known)
            } else if is_child || wrong!(AnybodyMovesAnybody) && known.belongs(who).is_some() {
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
            if !one_session || leads || !is_there {
                return Err(Stays::NotAllowed);
            }
            known.moves(at, who, parent, Belongs { group, ..its });
            Ok(())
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
            let parent = self.parent_now(known);
            known.moves(at, self.pid, parent, own);
            Ok(own.session)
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
                Means::One(one) => (one, one, None),
                Means::Group(group) => (Pid::FIRST, highest, Some(group)),
                Means::All => (Pid::FIRST, highest, None),
            };
            for (pid, person) in known.between(first, last) {
                let its = person.belongs().map(|its| its.group);
                let found = match person {
                    Person::Lives { member, runs, .. } => {
                        let runs = runs.as_ref();
                        Found::Lives { member, runs }
                    }
                    Person::Left(_) if !wrong!(WhoeverIsOverIsNobody) => Found::Over,
                    Person::Left(_) | Person::Comes | Person::OnlyAName(_) => continue,
                };
                if (group.is_none() || its == group) && !left_out(pid) {
                    anybody = true;
                    each(at, pid, found)
                }
            }
            anybody
        })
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
        let before =
            (self.family.known).with(at, |known, _| match known.people.get_mut(&self.pid) {
                Some(Number {
                    person: Person::Lives { runs, .. },
                    ..
                }) => runs.replace(its),
                _ => stop("a process that nobody knows runs"),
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
        at_its_end: Option<Signal>,
    ) -> Result<Unborn<S>, NoChild> {
        let (signals, sent_to_many) = self.signals.copy(at)?.ok_or(NoChild::Signal)?;
        let place = Place::new(at)?;
        let number = Vacant::new(at)?;
        let pid = (self.family.known).with(at, |known, _| known.takes_a_number(number));
        let pid = pid.ok_or(NoChild::NoNumber)?;
        match self.all.member(at, self.family.clone(), pid, signals) {
            Ok(member) => Ok(Unborn {
                member,
                place,
                at_its_end,
                sent_to_many,
            }),
            Err(why) => {
                if !wrong!(NoMemoryKeepsTheNumber) {
                    self.forgets(at, pid)
                }
                Err(why.into())
            }
        }
    }
    /// The rest of its fork has failed.
    pub(crate) fn never_comes(&self, at: &mut At<'_, Top>, child: Unborn<S>) {
        self.forgets(at, child.member.pid)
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
            sent_to_many,
        } = child;
        let pid = member.pid;
        let done = self.family.known.with(at, |known, at| {
            let look = |at: &mut At<'_, _>| match self.signals.sent_to_many(at) == sent_to_many {
                false if !wrong!(GroupMissesTheNewChild) => Err(NotNow::Signal),
                _ => Ok(()),
            };
            let forked = ready.commit(at, look)?;
            let Belongs { group, .. } = known.begins(member, Some(self.pid), Some(forked));
            self.children
                .with(at, |all, _| all.gets(place, pid, at_its_end, group));
            Ok::<_, NotNow>(())
        });
        if done.is_err() && !wrong!(KilledForkKeepsTheNumber) {
            self.forgets(at, pid)
        }
        done.map(|_| pid)
    }
    /// The process has ended, and all its files are closed. Its children get another parent, and its own parent hears of it.
    pub(crate) fn leaves(&self, at: &mut At<'_, Drain>, how: Status) {
        let mut leaving = Leaving::new(self, how);
        let gone = loop {
            let known = &self.family.known;
            if let Some(gone) = known.with(at, |known, at| leaving.goes_on(known, at)) {
                break gone;
            }
        };
        drop(gone)
    }
    /// Waits for a child, as `wants` has it. If one has ended, it is gone after this, unless somebody only looks.
    pub(crate) fn waits(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        wants: Wants,
    ) -> Result<Got, Ended> {
        let Wants { whom, how } = wants;
        let own = || (self.family.known).with(at, |known, _| self.group_now(known));
        let whom = Means::new(whom, own);
        let got = (self.children).wait(at, me, Wants { whom, how }, signal::until_a_signal())?;
        if let Got::Child(pid, _) = got
            && !wants.how.only_looks()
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
    /// So many have ever come.
    came: Turn,
    /// So many parents are just [`Leaving`] it their children. Until they have left, a wait goes on: neither one that comes ends
    /// it, nor one that was there before.
    ///
    /// Bare: a count of processes.
    leaving: u32,
}
/// What remains of a child that has ended, until its parent has waited for it: sigaction(2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Remains {
    Status,
    /// Its parent ignores SIGCHLD, or has `SA_NOCLDWAIT` with it. That counts only for children that send SIGCHLD (#4694).
    Nothing,
}
/// How many children came to this parent before this one. An orphan comes to its new parent when it gets that one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Turn(u64);
impl Turn {
    /// As many as both together.
    fn and(self, more: Turn) -> Turn {
        Turn(must(self.0.checked_add(more.0), "2^64 children"))
    }
}
#[derive(Clone, Copy)]
struct Child {
    turn: Turn,
    life: Life,
    /// The signal that its parent gets when it ends.
    at_its_end: Option<Signal>,
    /// The same as in [`Belongs`]. A wait looks only at what is in its own gate, so it's here too.
    group: Group,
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
    fn of_another(self) -> Child {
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
            came: Turn(0),
            leaving: 0,
        }
    }
    /// Another parent begins to leave its children here. So many have ever come to it, and there is a turn for each. Says how
    /// many had come here before.
    fn one_leaves(&mut self, so_many: Turn) -> Turn {
        if wrong!(OrphansComeBeforeTheirParentGoes) {
            return self.came;
        }
        let leaving = self.leaving.checked_add(1);
        self.leaving = must(leaving, "there aren't that many processes");
        if wrong!(OrphansStandApart) {
            return self.came;
        }
        let all = self.came.and(so_many);
        mem::replace(&mut self.came, all)
    }
    fn one_has_left(&mut self) {
        if wrong!(OrphansComeBeforeTheirParentGoes) {
            return;
        }
        let leaving = self.leaving.checked_sub(1);
        self.leaving = must(leaving, "more parents have gone than have begun to leave")
    }
    /// The end of the row.
    fn next_turn(&mut self) -> Turn {
        let turn = self.came;
        self.came = turn.and(Turn(1));
        turn
    }
    /// It is new, and comes to the end of the row.
    fn gets(&mut self, place: Place<S>, pid: Pid, at_its_end: Option<Signal>, group: Group) {
        let child = Child {
            turn: self.next_turn(),
            life: Life::Lives,
            at_its_end,
            group,
        };
        self.puts(place, pid, child)
    }
    fn puts(&mut self, place: Place<S>, pid: Pid, child: Child) {
        let turn = if wrong!(ARowGoesByTheNumbers) {
            Turn(pid.get().into())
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
    fn loses(&mut self, pid: Pid) -> Option<(Place<S>, Child)> {
        let (number, child) = self.all.take(&pid)?;
        let stands = (child.stands()).map(|stand| {
            let (room, _) = must(self.row.take(&stand), NOT_IN_THE_ROW);
            room
        });
        Some((Place { number, stands }, child))
    }
    /// Any of them, dead or alive.
    fn loses_one(&mut self) -> Option<(Pid, Place<S>, Child)> {
        let (&pid, _) = self.all.starting_at(&Pid::FIRST)?;
        let (place, child) = self.loses(pid)?;
        Some((pid, place, child))
    }
    /// The signal that this one sends when it ends.
    fn at_its_end(&self, pid: Pid) -> Option<Signal> {
        self.all.get(&pid)?.at_its_end
    }
    /// Says whether it stays, for somebody to wait for. If this parent ignores its children, there never was a status.
    #[must_use]
    fn ends(&mut self, pid: Pid, how: Status, remains: Remains) -> bool {
        const NOT_ITS: &str = "a child ends that isn't its parent's";
        let (place, child) = must(self.loses(pid), NOT_ITS);
        let counts = child.sort() == Sort::Ordinary || wrong!(AnySignalIsIgnored);
        if remains == Remains::Nothing && counts && !wrong!(IgnoredChildStays) {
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
                ..child
            },
        );
        true
    }
    /// The first one in this half of the row, or of a group's, among those that a wait sees.
    fn first(&self, group: Option<Group>, half: Half, sees: Sees) -> Option<Pid> {
        let of = |sort| {
            let turn = Turn(0);
            let begin = Stand {
                group,
                half,
                sort,
                turn,
            };
            let (&stand, &pid) = self.row.starting_at(&begin)?;
            (Stand { turn, ..stand } == begin).then_some((stand.turn, pid))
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
    /// The child with this number, if a wait sees it.
    fn one(&self, pid: Pid, sees: Sees) -> Option<&Child> {
        let seen = |child: &&Child| match sees {
            Sees::Ordinary => child.sort() == Sort::Ordinary,
            Sees::Clones => child.sort() == Sort::Clone || wrong!(ClonesAreAll),
            Sees::All => true,
        };
        self.all.get(&pid).filter(seen)
    }
    /// The first of those that are meant and have ended. Whoever waits only for a child that stops never finds one here.
    fn over(&self, wants: &Wants<Means>) -> Option<(Pid, Status)> {
        if !wants.how.for_ends() && !wrong!(AnEndIsAStop) {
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
    type Want = Wants<Means>;
    type Got = Got;
    const NAME: &'static str = "the end of a child";
    /// If the last child that is meant moves to another group, whoever waits hears at once that there is nobody. On Linux (6.12,
    /// x86-64) it sleeps on, until a signal comes or another child has come into the group and ended.
    fn ready(&self, wants: &Wants<Means>) -> bool {
        // On real Linux there is no moment in which a parent has left only some of its children. So nobody hears "not yet" in one.
        if self.leaving > 0 && !(wants.how.at_once() && wrong!(NotYetInTheMiddle)) {
            return false;
        }
        let nobody = !self.has(wants) || wrong!(LivingIsNobody);
        let at_once = wants.how.at_once() && !wrong!(AtOnceWaits);
        self.over(wants).is_some() || at_once || nobody && !wrong!(NobodyIsForgotten)
    }
    fn take(&mut self, wants: &Wants<Means>) -> Got {
        let whom = if wrong!(AnyChildWillDo) {
            Means::All
        } else {
            wants.whom
        };
        let wants = Wants { whom, ..*wants };
        match self.over(&wants) {
            Some((pid, how)) => {
                if !wants.how.only_looks() || wrong!(ALookTakes) {
                    drop(self.loses(pid))
                }
                Got::Child(pid, how)
            }
            None if self.has(&wants) && !wrong!(LivingIsNobody) => Got::NotYet,
            None => Got::Nobody,
        }
    }
}

#[cfg(test)]
mod tests;
