//! One PID namespace: who is in it, who is whose parent, and how a parent hears of its child's end. pid_namespaces(7).
//!
//! It knows nothing of registers, of files or of a program's memory: `process.rs` has the calls. So the model `families`
//! in `carrick-kernel` can run this very file.
use carrick_kernel::ForkReady;
use carrick_linux_abi::{Pid, WaitStatus, Whom};
use carrick_mem::{Map, NoMemory, Pool, Pooled, Ref, Sys, Vacant};
use carrick_sync::{
    At, Current, Drain, Ended, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top,
    Until,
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
        people.insert(place, Pid::FIRST, Person::Comes);
        let known = Locked::new(Known {
            people,
            last: Pid::FIRST,
        });
        let family = Ref::new(at, &self.families, Family { known })?;
        self.member(at, family, Pid::FIRST)
    }
    fn member(
        &'static self,
        at: &mut At<'_, Top>,
        family: Ref<Family<S>>,
        pid: Pid,
    ) -> Result<Ref<Member<S>>, NoMemory> {
        let member = Member {
            all: self,
            family,
            pid,
            children: Gate::new(Children::new()),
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
        let left = (self.known).with(at, |known, _| {
            known.people.starting_at(&Pid::FIRST).is_some()
        });
        check(
            !left,
            "a number is still taken, and the whole family has gone",
        )
    }
}
struct Known<S: Sys> {
    people: Map<Pid, Person<S>, S>,
    /// The number that was given out last.
    last: Pid,
}
impl<S: Sys> Law for Known<S> {
    /// Nobody waits for it: a parent waits for its own [`Children`].
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
enum Person<S: Sys> {
    /// The number is taken, and its fork or its launch isn't that far yet.
    Comes,
    Lives {
        member: Ref<Member<S>>,
        /// `None` for the first process, and for whoever outlives that.
        parent: Option<Pid>,
    },
    /// It has ended, and nobody has waited for it.
    Left,
}
/// One of those whom a call means, in the hold of the family's lock that has found it.
#[derive(Debug)]
pub(crate) enum Found<T> {
    Lives(T),
    /// It has ended, and nobody has waited for it. `kill` finds it all the same, and a signal does nothing to it: kill(2).
    Over,
}
/// So many children change their parent in one hold, because every other CPU may be waiting for the lock.
const AT_ONCE: usize = 16;
/// The highest number: proc_sys_kernel(5), `pid_max`.
const HIGHEST: u32 = 4_194_303;
/// The one that comes after it, as on real Linux (#4694). So the numbers below are given out only once.
const AND_THEN: u32 = 300;
const IS_A_NUMBER: &str = "a number is from 1 to the highest";

impl<S: Sys> Known<S> {
    /// May somebody new have this number? That isn't the same as whether anybody is called so. A group keeps the number of the
    /// process that made it, also after somebody has waited for that one (#4694, fact 9). Slice 5 has groups, and asks for
    /// them here.
    fn is_free(&self, number: Pid) -> bool {
        self.people.get(&number).is_none()
    }
    /// The next one that is free. `None` if all are taken.
    fn takes_a_number(&mut self, place: Vacant<Pid, Person<S>, S>) -> Option<Pid> {
        let mut next = self.last;
        for _ in 0..HIGHEST {
            let after = next.get().saturating_add(1);
            let after = if after > HIGHEST { AND_THEN } else { after };
            next = must(Pid::new(after), IS_A_NUMBER);
            if self.is_free(next) || wrong!(TwoHaveOneNumber) {
                self.people.insert(place, next, Person::Comes);
                self.last = next;
                return Some(next);
            }
        }
        None
    }
    fn begins(&mut self, member: Ref<Member<S>>, parent: Option<Pid>) {
        let person = self.people.get_mut(&member.pid);
        let person = must(person, "a process begins, and nobody has kept its number");
        check(
            matches!(person, Person::Comes),
            "two processes begin with one number",
        );
        *person = Person::Lives { member, parent }
    }
    fn living(&self, who: Pid) -> Option<&Ref<Member<S>>> {
        match self.people.get(&who)? {
            Person::Lives { member, .. } => Some(member),
            Person::Comes | Person::Left => None,
        }
    }
    /// All whose numbers are from `first` to `last`, by their numbers.
    fn between(&self, first: Pid, last: Pid) -> impl Iterator<Item = (Pid, &Person<S>)> {
        let mut next = Some(first);
        iter::from_fn(move || {
            let (&pid, person) = self.people.starting_at(&next?)?;
            next = Pid::new(pid.get().saturating_add(1));
            (pid <= last).then_some((pid, person))
        })
    }
    /// It has ended, and its parent hears of that in this same hold. Drop what comes back once the lock is open.
    #[must_use]
    fn loses(&mut self, at: &mut At<'_, FamilyL>, pid: Pid, how: WaitStatus) -> Ref<Member<S>> {
        let person = must(self.people.get_mut(&pid), "nobody knows who leaves");
        let (member, parent) = match mem::replace(person, Person::Left) {
            Person::Lives { member, parent } => (member, parent),
            Person::Comes | Person::Left => stop("a process leaves that isn't there"),
        };
        match parent.and_then(|parent| self.living(parent)) {
            Some(parent) => parent.children.with(at, |all, _| all.ends(pid, how)),
            None => drop(self.people.remove(&pid)),
        }
        member
    }
}

/// A process that has ended leaves its family. Its children go to the first process, dead or alive, in the order in which they
/// had come. If that has gone too, nobody will ever wait for them.
///
/// On real Linux all of this is one step, however many children it has. Here only so many change their parent in one hold.
/// So the first process gets nobody until this one has left as well, and all of them stand side by side in its row, whoever else
/// comes meanwhile: see [`Children::leaving`].
struct Leaving<'a, S: Sys> {
    who: &'a Member<S>,
    how: WaitStatus,
    /// The first process, once it has got one of them, and how many had come to it before that.
    heir: Option<(Ref<Member<S>>, Turn)>,
    /// Under a mistake: it has looked for its last child, in a hold of its own.
    #[cfg(carrick_planted)]
    looked: bool,
}
impl<'a, S: Sys> Leaving<'a, S> {
    fn new(who: &'a Member<S>, how: WaitStatus) -> Self {
        Leaving {
            who,
            how,
            heir: None,
            #[cfg(carrick_planted)]
            looked: false,
        }
    }
    /// Its own parent hears of its end, and then whoever waits may get its children too.
    fn goes(&mut self, known: &mut Known<S>, at: &mut At<'_, FamilyL>) -> Ref<Member<S>> {
        let gone = known.loses(at, self.who.pid, self.how);
        if let Some((heir, _)) = self.heir.take() {
            heir.children.with(at, |all, _| all.one_has_left())
        }
        gone
    }
    /// One hold. If no child is left, the process leaves in this same hold, because until then somebody else may leave it one.
    /// Drop what comes back once the lock is open. `None` if there may be more children.
    #[must_use]
    fn goes_on(
        &mut self,
        known: &mut Known<S>,
        at: &mut At<'_, FamilyL>,
    ) -> Option<Ref<Member<S>>> {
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
            match known.people.get_mut(&pid) {
                Some(Person::Lives { parent, .. }) => {
                    *parent = first.as_ref().map(|first| first.pid);
                }
                Some(Person::Left) if first.is_none() => drop(known.people.remove(&pid)),
                Some(Person::Left) => {}
                Some(Person::Comes) | None => stop("a child that nobody knows"),
            }
            if let Some(first) = &first {
                let (_, before) = self.heir.get_or_insert_with(|| {
                    let so_many = who.children.with(at, |all, _| all.came);
                    let begin = |all: &mut Children<S>, _: &mut At<'_, _>| all.one_leaves(so_many);
                    (first.clone(), first.children.with(at, begin))
                });
                let turn = before.and(child.turn);
                let child = Child { turn, ..child };
                first.children.with(at, |all, _| {
                    if wrong!(OrphansStandApart) {
                        return all.gets(place, pid, child.life);
                    }
                    all.puts(place, pid, child)
                })
            }
        }
        None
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
}
impl<S: Sys> Pooled for Member<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// A child with its number, and room for it wherever its parent will look. Nobody can find it yet.
#[must_use = "its number is taken: `commit` it, or it `never_comes`"]
pub(crate) struct Unborn<S: Sys> {
    member: Ref<Member<S>>,
    place: Place<S>,
}
impl<S: Sys> Unborn<S> {
    pub(crate) fn member(&self) -> &Ref<Member<S>> {
        &self.member
    }
}
/// Why there can be no child.
pub(crate) enum NoChild {
    NoMemory,
    /// Every number is taken.
    NoNumber,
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
        (self.family.known).with(at, |known, _| match known.people.get(&self.pid) {
            Some(Person::Lives { parent, .. }) => *parent,
            Some(Person::Comes | Person::Left) | None => stop("a process that nobody knows asks"),
        })
    }
    /// Everybody whom this process means by `whom`, as kill(2) has it. All of them are found in one hold of the family's lock, and
    /// `each` is called in that hold. So a process that forks meanwhile does so before it or after it: its child is among them,
    /// or its [`commit`](Member::commit) finds what `each` has left with the parent. Whoever is still to come isn't there yet.
    ///
    /// `Everybody` is neither this process nor the first one: kill(2), "Notes". Everybody is in the group that the first process
    /// has made, until slice 5 has `setpgid`.
    ///
    /// Says whether there was anybody. If not, it's ESRCH.
    #[cfg_attr(not(test), expect(dead_code, reason = "2.7: `kill`"))]
    pub(crate) fn means(
        &self,
        at: &mut At<'_, Top>,
        whom: Whom,
        mut each: impl FnMut(&mut At<'_, FamilyL>, Pid, Found<&Ref<Member<S>>>),
    ) -> bool {
        let (first, last) = match whom {
            Whom::One(one) => (one, one),
            Whom::Group(group) if group.maker() != Pid::FIRST && !wrong!(AnyGroupIsOurs) => {
                return false;
            }
            Whom::Group(_) | Whom::OwnGroup | Whom::Everybody => {
                (Pid::FIRST, must(Pid::new(HIGHEST), IS_A_NUMBER))
            }
        };
        let left_out = |pid| {
            let first = pid == Pid::FIRST && !wrong!(EverybodyIsTheFirstToo);
            let me = pid == self.pid && !wrong!(EverybodyIsMeToo);
            whom == Whom::Everybody && (first || me)
        };
        self.family.known.with(at, |known, at| {
            let mut anybody = false;
            for (pid, person) in known.between(first, last) {
                let found = match person {
                    Person::Lives { member, .. } => Found::Lives(member),
                    Person::Left if !wrong!(WhoeverIsOverIsNobody) => Found::Over,
                    Person::Left | Person::Comes => continue,
                };
                if !left_out(pid) {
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
        known.with(at, |known, _| known.begins(member.clone(), None))
    }
    /// The process's object goes. If its thread has left, the family has forgotten it by now, and somebody else may have
    /// its number. If it never had one, that is still to do, or the two would keep each other for ever.
    pub(crate) fn never_ran(member: &Ref<Member<S>>, at: &mut At<'_, Drain>) {
        let gone = member.family.known.with(at, |known, _| {
            let still = known.living(member.pid)?;
            ptr::eq(&raw const **still, &raw const **member)
                .then(|| known.people.remove(&member.pid))
        });
        drop(gone)
    }
    /// All that a child needs of its family. Nothing can run out after this.
    pub(crate) fn expects(&self, at: &mut At<'_, Top>) -> Result<Unborn<S>, NoChild> {
        let place = Place::new(at)?;
        let number = Vacant::new(at)?;
        let pid = (self.family.known).with(at, |known, _| known.takes_a_number(number));
        let pid = pid.ok_or(NoChild::NoNumber)?;
        match self.all.member(at, self.family.clone(), pid) {
            Ok(member) => Ok(Unborn { member, place }),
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
    /// The child is there from now on, and the whole family knows it before it runs. If this process has been killed, there
    /// never was one.
    pub(crate) fn commit(
        &self,
        at: &mut At<'_, Top>,
        ready: ForkReady<'_, S>,
        child: Unborn<S>,
    ) -> Result<Pid, Killed> {
        let Unborn { member, place } = child;
        let pid = member.pid;
        let done = self.family.known.with(at, |known, at| {
            // 2.7: has a signal been sent to the whole group?
            let forked = ready.commit(at, |_| Ok::<_, Killed>(()))?;
            self.children
                .with(at, |all, _| all.gets(place, pid, Life::Lives));
            known.begins(member, Some(self.pid));
            Ok(forked)
        });
        if done.is_err() && !wrong!(KilledForkKeepsTheNumber) {
            self.forgets(at, pid)
        }
        done.map(|_| pid)
    }
    /// The process has ended, and all its files are closed. Its children get another parent, and its own parent hears of it.
    pub(crate) fn leaves(&self, at: &mut At<'_, Drain>, how: WaitStatus) {
        let mut leaving = Leaving::new(self, how);
        let gone = loop {
            let known = &self.family.known;
            if let Some(gone) = known.with(at, |known, at| leaving.goes_on(known, at)) {
                break gone;
            }
        };
        drop(gone)
    }
    /// Waits until one of them has ended, and then that one is gone.
    pub(crate) fn waits(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        who: Who,
    ) -> Result<Got, Ended> {
        let got = self.children.wait(at, me, who, Until::default())?;
        if let Got::Child(pid, _) = got
            && !wrong!(NumberStaysTaken)
        {
            self.forgets(at, pid)
        }
        Ok(got)
    }
    /// The number is free again.
    fn forgets(&self, at: &mut At<'_, Top>, pid: Pid) {
        drop((self.family.known).with(at, |known, _| known.people.remove(&pid)))
    }
}

/// A process's own children, until it has waited for them.
struct Children<S: Sys> {
    all: Map<Pid, Child, S>,
    /// The same ones. So nobody looks at all of them to find the one whose turn it is.
    row: Map<Stand, Pid, S>,
    /// So many have ever come.
    came: Turn,
    /// So many parents are just [`Leaving`] it their children. Until they have left, a wait goes on: neither one that comes ends
    /// it, nor one that was there before.
    ///
    /// Bare: a count of processes.
    leaving: u32,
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
}
#[derive(Clone, Copy)]
enum Life {
    Lives,
    Over(WaitStatus),
}
/// Where a child stands in its parent's row: those that have ended come first. Among them a wait takes the one that came
/// first, whichever ended first, as on real Linux (#4694).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stand {
    Over(Turn),
    Lives(Turn),
}
impl Child {
    fn stand(&self) -> Stand {
        match self.life {
            Life::Over(_) => Stand::Over(self.turn),
            Life::Lives => Stand::Lives(self.turn),
        }
    }
}
/// Room for a child wherever its parent will look. It goes with the child to another parent.
struct Place<S: Sys> {
    number: Vacant<Pid, Child, S>,
    stand: Vacant<Stand, Pid, S>,
}
impl<S: Sys> Place<S> {
    fn new(at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
        Ok(Place {
            number: Vacant::new(at)?,
            stand: Vacant::new(at)?,
        })
    }
}
/// Whom a parent waits for.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Who {
    Any,
    One(Pid),
}
pub(crate) enum Got {
    Child(Pid, WaitStatus),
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
    /// It comes to the end of the row.
    fn gets(&mut self, place: Place<S>, pid: Pid, life: Life) {
        let turn = self.came;
        self.came = turn.and(Turn(1));
        self.puts(place, pid, Child { turn, life })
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
        let twice = self.row.insert(place.stand, child.stand(), pid);
        check(twice.is_none(), "two children have one turn")
    }
    fn loses(&mut self, pid: Pid) -> Option<(Place<S>, Child)> {
        let (number, child) = self.all.take(&pid)?;
        let (stand, _) = must(self.row.take(&child.stand()), NOT_IN_THE_ROW);
        Some((Place { number, stand }, child))
    }
    /// Any of them, dead or alive.
    fn loses_one(&mut self) -> Option<(Pid, Place<S>, Child)> {
        let (&pid, _) = self.all.starting_at(&Pid::FIRST)?;
        let (place, child) = self.loses(pid)?;
        Some((pid, place, child))
    }
    fn first_from(&self, stand: Stand) -> Option<(Child, Pid)> {
        let (_, &pid) = self.row.starting_at(&stand)?;
        Some((*must(self.all.get(&pid), NOT_IN_THE_ROW), pid))
    }
    fn ends(&mut self, pid: Pid, how: WaitStatus) {
        const NOT_ITS: &str = "a child ends that isn't its parent's";
        if wrong!(WhoeverEndsFirstIsFirst) {
            let (place, _) = must(self.loses(pid), NOT_ITS);
            return self.gets(place, pid, Life::Over(how));
        }
        let child = must(self.all.get_mut(&pid), NOT_ITS);
        let before = child.stand();
        child.life = Life::Over(how);
        let after = child.stand();
        let (place, _) = must(self.row.take(&before), NOT_IN_THE_ROW);
        self.row.insert(place, after, pid);
    }
    /// The first of those that `who` means and that have ended.
    fn over(&self, who: Who) -> Option<(Pid, WaitStatus)> {
        let (child, pid) = match who {
            Who::Any => self.first_from(Stand::Over(Turn(0)))?,
            Who::One(pid) => (*self.all.get(&pid)?, pid),
        };
        match child.life {
            Life::Over(how) => Some((pid, how)),
            Life::Lives => None,
        }
    }
    /// Whether it has any that `who` means.
    fn has(&self, who: Who) -> bool {
        match who {
            Who::Any => self.first_from(Stand::Over(Turn(0))).is_some(),
            Who::One(pid) => self.all.get(&pid).is_some(),
        }
    }
}
const NOT_IN_THE_ROW: &str = "a child isn't in its parent's row, or only there";
impl<S: Sys> State for Children<S> {
    type Want = Who;
    type Got = Got;
    const NAME: &'static str = "the end of a child";
    fn ready(&self, who: &Who) -> bool {
        let nobody = !self.has(*who) || wrong!(LivingIsNobody);
        let is_there = self.over(*who).is_some() || nobody && !wrong!(NobodyIsForgotten);
        self.leaving == 0 && is_there
    }
    fn take(&mut self, who: &Who) -> Got {
        let who = if wrong!(AnyChildWillDo) {
            Who::Any
        } else {
            *who
        };
        match self.over(who) {
            Some((pid, how)) => {
                drop(self.loses(pid));
                Got::Child(pid, how)
            }
            None => Got::Nobody,
        }
    }
}

#[cfg(test)]
mod tests;
