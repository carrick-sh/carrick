//! One PID namespace: who is in it, who is whose parent, and how a parent hears of its child's end. pid_namespaces(7).
//!
//! It knows nothing of registers, of files or of a program's memory: `process.rs` has the calls. So the model `families`
//! in `carrick-kernel` can run this very file.
use carrick_kernel::ForkReady;
use carrick_linux_abi::{Pid, WaitStatus};
use carrick_mem::{Map, NoMemory, Pool, Pooled, Ref, Sys, Vacant};
use carrick_sync::{
    At, Current, Drain, Ended, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top,
    Until,
};
use carrick_wire::{check, must, stop, wrong};
use core::{mem, ptr};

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
/// So many children change their parent in one hold, because every other CPU may be waiting for the lock.
const AT_ONCE: usize = 16;
/// The highest number: proc_sys_kernel(5), `pid_max`.
const HIGHEST: u32 = 4_194_303;
/// The one that comes after it, as on real Linux (#4694). So the numbers below are given out only once.
const AND_THEN: u32 = 300;

impl<S: Sys> Known<S> {
    /// The next one that is free. `None` if all are taken.
    fn takes_a_number(&mut self, place: Vacant<Pid, Person<S>, S>) -> Option<Pid> {
        let mut next = self.last;
        for _ in 0..HIGHEST {
            let after = next.get().saturating_add(1);
            let after = if after > HIGHEST { AND_THEN } else { after };
            next = must(Pid::new(after), "a number is from 2 to the highest");
            if self.people.get(&next).is_none() || wrong!(TwoHaveOneNumber) {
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
    /// Some of a dying parent's children go to the first process, dead or alive, in the order in which they had come. If that
    /// has gone too, nobody will ever wait for them. Says whether there may be more.
    fn adopts_from(&mut self, at: &mut At<'_, FamilyL>, parent: &Member<S>) -> bool {
        let is_first = parent.pid == Pid::FIRST || wrong!(OrphansAreNobodys);
        let first = (!is_first).then_some(Pid::FIRST);
        let first = first.and_then(|first| self.living(first).cloned());
        for _ in 0..AT_ONCE {
            let Some((pid, place, life)) = parent.children.with(at, |all, _| all.loses_one())
            else {
                return false;
            };
            match self.people.get_mut(&pid) {
                Some(Person::Lives { parent, .. }) => {
                    *parent = first.as_ref().map(|first| first.pid);
                }
                Some(Person::Left) if first.is_none() => drop(self.people.remove(&pid)),
                Some(Person::Left) => {}
                Some(Person::Comes) | None => stop("a child that nobody knows"),
            }
            if let Some(first) = &first {
                // If it has ended, that may be what the first process waits for.
                first.children.with(at, |all, _| all.gets(place, pid, life))
            }
        }
        true
    }
    /// It has ended, and its parent hears of that in this same hold. Drop what comes back once the lock is open.
    #[must_use]
    fn leaves(&mut self, at: &mut At<'_, FamilyL>, pid: Pid, how: WaitStatus) -> Ref<Member<S>> {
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
    pub(crate) fn parent(&self, at: &mut At<'_, Top>) -> Option<Pid> {
        (self.family.known).with(at, |known, _| match known.people.get(&self.pid) {
            Some(Person::Lives { parent, .. }) => *parent,
            Some(Person::Comes | Person::Left) | None => stop("a process that nobody knows asks"),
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
        if done.is_err() {
            self.forgets(at, pid)
        }
        done.map(|_| pid)
    }
    /// The process has ended, and all its files are closed. Its children get another parent, and its own parent hears of it.
    pub(crate) fn leaves(&self, at: &mut At<'_, Drain>, how: WaitStatus) {
        let known = &self.family.known;
        while known.with(at, |known, at| known.adopts_from(at, self)) {}
        drop(known.with(at, |known, at| known.leaves(at, self.pid, how)))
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
}
/// How many children came to this parent before this one. An orphan comes to its new parent when it gets that one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Turn(u64);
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
        }
    }
    /// It comes to the end of the row.
    fn gets(&mut self, place: Place<S>, pid: Pid, life: Life) {
        let turn = if wrong!(ARowGoesByTheNumbers) {
            Turn(pid.get().into())
        } else {
            self.came
        };
        let child = Child { turn, life };
        self.came = Turn(must(self.came.0.checked_add(1), "2^64 children"));
        let twice = self.all.insert(place.number, pid, child);
        check(twice.is_none(), "two children have one number");
        let twice = self.row.insert(place.stand, child.stand(), pid);
        check(twice.is_none(), "two children have one turn")
    }
    fn loses(&mut self, pid: Pid) -> Option<(Place<S>, Life)> {
        let (number, child) = self.all.take(&pid)?;
        let (stand, _) = must(self.row.take(&child.stand()), NOT_IN_THE_ROW);
        Some((Place { number, stand }, child.life))
    }
    /// The one that came first, dead or alive.
    fn loses_one(&mut self) -> Option<(Pid, Place<S>, Life)> {
        let over = self.first_from(Stand::Over(Turn(0)));
        let lives = self.first_from(Stand::Lives(Turn(0)));
        let first = if wrong!(TheDeadMoveFirst) {
            over.or(lives)
        } else {
            let both = over.into_iter().chain(lives);
            both.min_by_key(|(child, _)| child.turn)
        };
        let (_, pid) = first?;
        let (place, life) = self.loses(pid)?;
        Some((pid, place, life))
    }
    fn first_from(&self, stand: Stand) -> Option<(Child, Pid)> {
        let (_, &pid) = self.row.starting_at(&stand)?;
        Some((*must(self.all.get(&pid), NOT_IN_THE_ROW), pid))
    }
    fn ends(&mut self, pid: Pid, how: WaitStatus) {
        const NOT_ITS: &str = "a child ends that isn't its parent's";
        let child = must(self.all.get_mut(&pid), NOT_ITS);
        let before = child.stand();
        child.life = Life::Over(how);
        if wrong!(WhoeverEndsFirstIsFirst) {
            child.turn = self.came;
            self.came.0 += 1
        }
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
        self.over(*who).is_some() || nobody && !wrong!(NobodyIsForgotten)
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
