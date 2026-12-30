//! A set of things that are watched, and the line of those that somebody can take something from. Each entry is taken by exactly one.
//!
//! **A personality brings the rest:** what an entry is called, what can be watched, what a program gets back, and which of its threads is
//! woken first. Linux's `epoll` is one, and a port of another personality would be a second one (`SLICE5.md`, 5.7).
//!
//! **The gate of a thing is the one truth.** An entry waits there as an object. A grant says only "look", because it may be old by the time that
//! it's heard. `List::moves` looks, and is the only function that moves an entry. It's right whoever calls it and however often.
//!
//! **Out of the line, an entry waits at all gates of its thing for something. In line, it waits at one that still says something, until that
//! says nothing any more.** So a lookout shows something exactly as long as something in it is there, and can be watched itself.
//!
//! **What it shows changes after the list's lock has opened,** or everybody would be woken inside the kernel's lock. [`Watching`] sees to it
//! that an older change is dropped then.
use crate::{
    AllIdle, Finding,
    shape::{self, Nests, Refused, Shape},
    shown::{Comes, Rests, Says, Shown, Wants, Watching},
};
use carrick_arch::{PAGE, Pages};
use carrick_mem::{Held, Map, Nr, OneOf, Pool, Pooled, Ref, Sys, TakeError, Tally, Vacant};
use carrick_sync::{
    At, Current, Drain, Ended, Errand, Keep, Killed, Law, Level, Locked, MayAllocate,
    MayWaitForever, Mutex, NextPart, ObjectL, Observer, SizeL, State, Until, Watch, WatchL,
};
use carrick_wire::{must, wrong};
use core::{
    fmt::Debug,
    mem::{self, offset_of},
    ops::BitOr,
    ptr::{self, NonNull},
};

/// How often something has come to a gate. It only grows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Times(u64);
impl Times {
    pub const NEVER: Times = Times(0);
    pub fn once_more(&mut self) {
        self.0 = self.0.wrapping_add(1)
    }
}
/// Is there anything?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum There {
    Nothing,
    Something,
}
impl From<bool> for There {
    fn from(something: bool) -> There {
        if something {
            There::Something
        } else {
            There::Nothing
        }
    }
}
impl Says for There {
    const NOTHING: Self = There::Nothing;
    fn and(self, other: Self) -> Self {
        if self == There::Something {
            other
        } else {
            self
        }
    }
    fn without(self, other: Self) -> Self {
        if other == There::Nothing {
            self
        } else {
            other.and(There::Nothing)
        }
    }
}
/// Until when an entry waits at a gate.
#[derive(Clone, Copy, Debug)]
pub enum Awaits {
    Something,
    /// Something is there, and it has come more often than so. **Both:** something may have come and gone again, and nobody waits for that.
    SomethingNewerThan(Times),
    NothingAnyMore,
}
/// What a gate says of what counts for somebody. **It has one function for that,** and whoever waits there goes by the same one as whoever only
/// looks. If the two could differ, an entry would be granted, find nothing, wait, and be granted again, without an end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sight {
    pub there: There,
    pub news: Times,
}
impl Awaits {
    /// The only one who says so.
    pub fn is_met(self, by: Sight) -> bool {
        let Sight { there, news } = by;
        let something = there == There::Something;
        match self {
            Awaits::Something => something,
            Awaits::SomethingNewerThan(heard) => {
                news > heard && (something || wrong!(AnEdgeWithNothingThere))
            }
            Awaits::NothingAnyMore => !something,
        }
    }
}

/// What a personality brings.
pub trait Kind<S: Sys>: Sized + Send + Sync + 'static {
    /// What an entry is called.
    type Key: Ord + Copy + Debug + Send + Sync;
    /// What whoever takes an entry gets back, beside the signs.
    type Data: Copy + Send + Sync;
    /// What can be seen of a thing. Several together are one too.
    type Signs: Copy + BitOr<Output = Self::Signs> + Send + Sync;
    type Thing: Thing<Self, S>;
}
/// Something that can be watched. It has one gate or two.
pub trait Thing<K: Kind<S>, S: Sys>: Send + Sync + 'static {
    /// The nodes of an entry at these gates.
    type Places: Default + Send + Sync;
    /// What counts, as its gates know it.
    type Counts: Copy;
    /// The lookout that this is, if it's one. The kernel keeps [the shape](crate::shape) of those.
    fn lookout(&self) -> Option<&Ref<Lookout<K, S>>>;
    /// Which of these signs this gate can ever say. `None` if it's none of them, or if there is no such gate. Then nobody asks it, and nobody
    /// waits there.
    fn counts(&self, gate: Nth, signs: K::Signs) -> Option<Self::Counts>;
    /// What this gate says now of what counts.
    fn looks(&self, gate: Nth, at: &mut At<'_, WatchL>, counts: Self::Counts) -> Saw<K::Signs>;
    /// The entry waits at this gate from now on.
    fn enrols(
        entry: &Ref<Entry<K, S>>,
        gate: Nth,
        at: &mut At<'_, WatchL>,
        counts: Self::Counts,
        awaits: Awaits,
    );
    /// The entry doesn't wait at this gate any more, if it did.
    fn withdraws(entry: &Entry<K, S>, gate: Nth, at: &mut At<'_, WatchL>);
    /// Shows [the idle check](AllIdle::look) the entry's node at this gate.
    fn audits(entry: &Entry<K, S>, gate: Nth, idle: &mut AllIdle<'_, S>) -> Result<(), Finding>;
}
/// Which gate of a thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nth {
    First,
    Second,
}
/// How many gates a thing can have.
const MOST: usize = 2;
const GATES: [Nth; MOST] = [Nth::First, Nth::Second];
/// What somebody saw at a gate.
#[derive(Clone, Copy)]
pub struct Saw<Signs> {
    pub sight: Sight,
    /// All that is there, also if nobody has asked for it.
    pub signs: Signs,
}

/// What happens to an entry after it was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// It goes to the end of the line, as long as something is there.
    Stays,
    /// It leaves the line until something newer comes.
    WaitsForNewer,
    /// It leaves the line, and nothing counts until somebody [asks for it anew](Turn::asks_anew).
    WaitsToBeAsked,
}
/// What somebody wants to hear of an entry.
pub struct Asked<K: Kind<S>, S: Sys> {
    pub counts: K::Signs,
    pub data: K::Data,
    pub after: After,
}
impl<K: Kind<S>, S: Sys> Clone for Asked<K, S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<K: Kind<S>, S: Sys> Copy for Asked<K, S> {}

/// Something that is watched, for one lookout. It has no thread. Whether it's in line, and what was asked, is in the lookout's list: whoever
/// has that lock knows it all.
pub struct Entry<K: Kind<S>, S: Sys> {
    of: Ref<Lookout<K, S>>,
    key: K::Key,
    /// Whoever tells it of the end of what it watches, and its place there.
    by: Ref<Onlookers<K, S>>,
    nth: Ticket,
    pub thing: K::Thing,
    pub places: <K::Thing as Thing<K, S>>::Places,
}
impl<K: Kind<S>, S: Sys> Pooled for Entry<K, S> {
    /// It has left its gates before, or its nodes would have a count.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Whatever the state of its thing's gate is.
impl<K: Kind<S>, S: Sys, T: State> Observer<T> for Entry<K, S> {
    type Ref = Ref<Self>;
    fn granted(this: &Self::Ref, at: &mut At<'_, Drain>, _: T::Got) {
        // A newer entry may have its key by now. That one is looked at then, which is right at any time.
        Lookout::changes_at_a_drain(&this.of, at, |list, at| ((), list.moves(this.key, at)))
    }
}

/// A place in line. Later ones are behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ticket(u64);
impl Ticket {
    fn next(self) -> Ticket {
        Ticket(self.0.wrapping_add(1))
    }
}
/// A lookout that goes among those in another one, and the room for it there.
type Nested<K, S> = (Ref<Lookout<K, S>>, Vacant<Ticket, Ref<Lookout<K, S>>, S>);
/// An entry that is nowhere yet, with all the room that it needs.
struct New<K: Kind<S>, S: Sys> {
    kept: Kept<K, S>,
    room: Vacant<K::Key, Kept<K, S>, S>,
    there: Vacant<Ticket, Ref<Entry<K, S>>, S>,
    among: Option<Nested<K, S>>,
}
/// An entry, as its lookout knows it.
struct Kept<K: Kind<S>, S: Sys> {
    entry: Ref<Entry<K, S>>,
    asked: Asked<K, S>,
    /// Does anybody want to hear of it? Not after [`After::WaitsToBeAsked`].
    is_asked: bool,
    place: Place<K, S>,
    /// What each gate had said when somebody last took this. `None` if nobody has.
    heard: Option<[Times; MOST]>,
    /// Its place among those that are lookouts, if it's one.
    nested: Option<Ticket>,
    /// It's one of so many that its container may have.
    _one: OneOf<S>,
}
impl<K: Kind<S>, S: Sys> Kept<K, S> {
    /// What this gate has to say for the entry to come into the line.
    fn awaits(&self, gate: Nth) -> Awaits {
        match &self.heard {
            Some(heard) => Awaits::SomethingNewerThan(gate.of(heard)),
            None => Awaits::Something,
        }
    }
}
enum Place<K: Kind<S>, S: Sys> {
    InLine(Ticket),
    /// It takes the room for its place in line along, so it can always come back.
    Out(Vacant<Ticket, K::Key, S>),
    /// Only while it goes from one to the other.
    Moving,
}
struct List<K: Kind<S>, S: Sys> {
    all: Map<K::Key, Kept<K, S>, S>,
    line: Map<Ticket, K::Key, S>,
    next: Ticket,
    /// The lookouts that are watched here. So nobody goes through all entries for them.
    nested: Map<Ticket, Ref<Lookout<K, S>>, S>,
    next_nested: Ticket,
    /// Those who watch this lookout's own file. It's here once a lookout has been among them, and its list says where this one is.
    own: Option<Ref<Onlookers<K, S>>>,
    /// Is anything in line? **It's news whenever an entry has come there.**
    shown: Shown<There>,
    /// Bare: how many entries there are.
    many: usize,
    /// Bare: how many of them are lookouts.
    many_nested: usize,
    held: Held<S>,
}
impl<K: Kind<S>, S: Sys> Law for List<K, S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<K: Kind<S>, S: Sys> List<K, S> {
    /// Is this the entry with its key, or did a newer one come after it?
    fn has(&self, entry: &Ref<Entry<K, S>>) -> bool {
        (self.all.get(&entry.key)).is_some_and(|kept| ptr::eq(&*kept.entry, &**entry))
    }
    /// Puts an entry where it belongs now, and lets it wait for what would change that. Says if it has come into the line.
    fn moves(&mut self, key: K::Key, at: &mut At<'_, WatchL>) -> Comes {
        let mut comes = Comes::Nothing;
        let Some(kept) = self.all.get_mut(&key) else {
            return comes;
        };
        let entry = kept.entry.clone();
        // It may wait there still, or again: another CPU was here meanwhile.
        for gate in GATES {
            K::Thing::withdraws(&entry, gate, at)
        }
        let asked = kept.asked.counts;
        // Only the gates that can say anything of what counts. Has it something?
        let all = GATES.map(|gate| {
            let counts = entry.thing.counts(gate, asked).filter(|_| kept.is_asked)?;
            let awaits = kept.awaits(gate);
            let says = awaits.is_met(entry.thing.looks(gate, at, counts).sight);
            Some((gate, counts, awaits, says))
        });
        let is_there = all.iter().flatten().any(|(_, _, _, says)| *says);
        match (mem::replace(&mut kept.place, Place::Moving), is_there) {
            (Place::Out(room), true) => {
                let ticket = self.next;
                self.next = ticket.next();
                self.line.insert(room, ticket, key);
                kept.place = Place::InLine(ticket);
                if !wrong!(ComingIntoLineIsNoNews) {
                    comes = Comes::More
                }
            }
            (Place::InLine(ticket), false) => {
                let (room, _) = must(self.line.take(&ticket), IN_LINE);
                kept.place = Place::Out(room)
            }
            (place, _) => kept.place = place,
        }
        for (gate, counts, awaits, says) in all.into_iter().flatten() {
            let awaits = if is_there {
                Awaits::NothingAnyMore
            } else {
                awaits
            };
            // At a gate that says nothing already, it would be granted at once, look, and be here again.
            if is_there && !says && !wrong!(InLineAtTwoGates) {
                continue;
            }
            K::Thing::enrols(&entry, gate, at, counts, awaits);
            if is_there && !wrong!(InLineAtTwoGates) {
                break;
            }
        }
        comes
    }
    /// So many frames would all of it take, with the lookout itself. So an empty one counts too.
    fn counts(&mut self) {
        let each = size_of::<Entry<K, S>>()
            + Vacant::<K::Key, Kept<K, S>, S>::LEN
            + Vacant::<Ticket, K::Key, S>::LEN
            + Vacant::<Ticket, Ref<Entry<K, S>>, S>::LEN;
        let entries = if wrong!(AnEntryCountsForNobody) {
            0
        } else {
            let nested = Vacant::<Ticket, Ref<Lookout<K, S>>, S>::LEN;
            let nested = if wrong!(ANestedOneCountsForNobody) {
                0
            } else {
                self.many_nested.saturating_mul(nested)
            };
            self.many.saturating_mul(each).saturating_add(nested)
        };
        let itself = if wrong!(AnEmptyLookoutCountsForNobody) {
            0
        } else {
            size_of::<Lookout<K, S>>() + size_of::<Watching<There, S>>()
        };
        let now = Pages(entries.saturating_add(itself).div_ceil(PAGE));
        let before = self.held.here();
        self.held.more(Pages(now.0.saturating_sub(before.0)));
        self.held.fewer(Pages(before.0.saturating_sub(now.0)))
    }
}
const IN_LINE: &str = "an entry in line is there";
impl Nth {
    fn of(self, each: &[Times; MOST]) -> Times {
        let [first, second] = each;
        match self {
            Nth::First => *first,
            Nth::Second => *second,
        }
    }
}

/// Where all lookouts of a kind come from, and their entries.
pub struct Lookouts<K: Kind<S>, S: Sys> {
    all: Pool<Lookout<K, S>>,
    entries: Pool<Entry<K, S>>,
    onlookers: Pool<Onlookers<K, S>>,
    watching: Pool<Watching<There, S>>,
    rests: &'static Rests<S>,
    shape: Shape<S>,
    /// Bare: how many things all the lookouts of a container may watch together.
    most: usize,
}
impl<K: Kind<S>, S: Sys> Lookouts<K, S> {
    /// So many bytes one entry takes at most, wherever it lies. Each piece of the heap is a power of two.
    pub const EACH: usize = Pool::<Entry<K, S>>::EACH_LISTED
        + Vacant::<K::Key, Kept<K, S>, S>::LEN.next_power_of_two()
        + Vacant::<Ticket, K::Key, S>::LEN.next_power_of_two()
        + Vacant::<Ticket, Ref<Entry<K, S>>, S>::LEN.next_power_of_two()
        + Vacant::<Ticket, Ref<Lookout<K, S>>, S>::LEN.next_power_of_two();
    /// `rests` is the kernel's.
    ///
    /// Bare: `most` is how many things all the lookouts of a container may watch together.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        rests: &'static Rests<S>,
        most: usize,
    ) -> Result<Self, TakeError> {
        Ok(Lookouts {
            most,
            all: Pool::new::<S>(),
            // For the idle check. It asks for each object that waits.
            entries: Pool::listed::<S, _>(at)?,
            onlookers: Pool::new::<S>(),
            watching: Pool::new::<S>(),
            rests,
            shape: Shape::default(),
        })
    }
    /// For whoever has them, while every CPU is idle: should one of the entries have been put in line, or have left it?
    pub fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        idle.each(&self.entries, |entry, idle| {
            GATES
                .into_iter()
                .try_for_each(|gate| K::Thing::audits(entry, gate, idle))
        })
    }
}
/// See above. Its entries hold it, so it has to [end](Self::ends) before it goes.
pub struct Lookout<K: Kind<S>, S: Sys> {
    from: &'static Lookouts<K, S>,
    /// Whoever takes something out, or changes what is watched.
    turn: Mutex<(), SizeL, S>,
    list: Locked<List<K, S>, WatchL, S>,
    /// For whoever ends it, in [parts](Self::ends).
    rest: NextPart,
    /// Whom it counts for.
    by: Ref<Tally<S>>,
    /// Where everybody waits who sleeps for it or watches it.
    pub watching: Ref<Watching<There, S>>,
}
impl<K: Kind<S>, S: Sys> Pooled for Lookout<K, S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Why an entry couldn't be added.
#[derive(Debug)]
pub enum NotAdded {
    IsThere,
    /// Its container watches as much as it may: [`Lookouts`].
    TooMany,
    /// It's a lookout, and [the shape](crate::shape) doesn't allow it there.
    DoesntFit(Refused),
    NoMemory,
    /// Somebody has killed the thread while it waited for memory.
    Killed(Killed),
}
impl From<TakeError> for NotAdded {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NotAdded::NoMemory,
            TakeError::Killed(why) => NotAdded::Killed(why),
        }
    }
}
impl From<Refused> for NotAdded {
    fn from(why: Refused) -> Self {
        match why {
            Refused::Killed(why) => NotAdded::Killed(why),
            Refused::ARing | Refused::TooLong | Refused::TooMany => NotAdded::DoesntFit(why),
        }
    }
}
/// No entry has this key.
#[derive(Debug, PartialEq, Eq)]
pub struct NotThere;
/// Something that somebody takes. It counts as taken once it's [settled](Turn::settles). Until then nothing has changed, so a copy may fail.
pub struct Taken<K: Kind<S>, S: Sys> {
    pub data: K::Data,
    pub signs: K::Signs,
    entry: Ref<Entry<K, S>>,
    ticket: Ticket,
    /// From the look that `signs` are from. What comes after that is news.
    heard: [Times; MOST],
}
/// How far a call has come. It takes what was in line when it began, also if it comes back for more.
#[derive(Clone, Copy)]
pub struct Way {
    from: Ticket,
    /// The first one that isn't its.
    end: Ticket,
}
const IN_LINE_NOW: Wants<There> = Wants {
    counts: There::Something,
    until: Awaits::Something,
};
/// The turn of a lookout.
pub struct Turn<'l, K: Kind<S>, S: Sys> {
    of: &'l Ref<Lookout<K, S>>,
    me: &'l Current<'l, S>,
}
/// Which lookouts are in which.
impl<K: Kind<S>, S: Sys> Nests for Ref<Lookout<K, S>> {
    type Place = Ticket;
    /// It's one hold downwards and two upwards, and each is short.
    fn next(
        &self,
        at: &mut At<'_, Drain>,
        way: shape::Way,
        behind: Option<Ticket>,
    ) -> Option<(Ticket, Self)> {
        let from = behind.map_or(Ticket(0), Ticket::next);
        match way {
            shape::Way::Down => self.list.with(at, |list, _| {
                let (nth, inner) = list.nested.starting_at(&from)?;
                Some((*nth, inner.clone()))
            }),
            shape::Way::Up => {
                let own = self.list.with(at, |list, _| list.own.clone())?;
                own.list.with(at, |list, _| {
                    let (nth, entry) = list.all.starting_at(&from)?;
                    Some((*nth, entry.of.clone()))
                })
            }
        }
    }
    fn is(&self, other: &Self) -> bool {
        ptr::eq(&**self, &**other)
    }
}

impl<K: Kind<S>, S: Sys> Lookout<K, S> {
    /// It counts for `by`, with all its entries.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static Lookouts<K, S>,
        by: Ref<Tally<S>>,
    ) -> Result<Ref<Self>, TakeError> {
        let mut list = List {
            all: Map::new(),
            line: Map::new(),
            next: Ticket(0),
            nested: Map::new(),
            next_nested: Ticket(0),
            own: None,
            shown: Shown::new(There::Nothing),
            many: 0,
            many_nested: 0,
            held: Held::nothing(by.clone()),
        };
        list.counts();
        let watching = Watching::new(at, &from.watching, from.rests, list.shown)?;
        let new = Lookout {
            from,
            turn: Mutex::new(()),
            list: Locked::new(list),
            rest: NextPart::new(goes_on::<Self, S>),
            by,
            watching,
        };
        Ref::new(at, &from.all, new)
    }
    /// Only a kill ends the wait for it. Whoever has it may wait for memory, for a copy, or for the lock of [the shape](crate::shape), and whoever has
    /// that lock waits for nobody.
    pub fn in_turn<H: MayWaitForever, R>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        f: impl FnOnce(&Turn<'_, K, S>, &mut At<'_, SizeL>) -> R,
    ) -> Result<R, Ended> {
        this.turn.with(at, me, Until::default(), |(), at| {
            f(&Turn { of: this, me }, at)
        })
    }
    /// Is anything in line now?
    pub fn looks<H: Level>(&self, at: &mut At<'_, H>) -> There {
        self.list.with(at, |list, _| list.shown).is()
    }
    /// Sleeps until something is in line. Somebody else may have it by then.
    pub fn sleeps<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<(), Ended> {
        let read = self.list.with(at, |list, _| list.shown);
        if IN_LINE_NOW.is_met(&read) {
            return Ok(());
        }
        self.watching.sleeps(at, me, read, IN_LINE_NOW, until)
    }
    /// The same for one of several things that somebody waits for, or for a wait with more to it. `None` if something is in line now.
    pub fn watch<'a, H: MayAllocate>(
        &'a self,
        at: &mut At<'_, H>,
        me: &Current<'a, S>,
    ) -> Option<Watch<'a, Shown<There>, ObjectL, S>> {
        let read = self.list.with(at, |list, _| list.shown);
        (!IN_LINE_NOW.is_met(&read)).then(|| self.watch_from(at, me, read))
    }
    /// The same, whatever is in line. If something is, the wait is over at once.
    pub fn watch_anyway<'a, H: MayAllocate>(
        &'a self,
        at: &mut At<'_, H>,
        me: &Current<'a, S>,
    ) -> Watch<'a, Shown<There>, ObjectL, S> {
        let read = self.list.with(at, |list, _| list.shown);
        self.watch_from(at, me, read)
    }
    fn watch_from<'a, H: MayAllocate>(
        &'a self,
        at: &mut At<'_, H>,
        me: &Current<'a, S>,
        read: Shown<There>,
    ) -> Watch<'a, Shown<There>, ObjectL, S> {
        self.watching.shows(at, read);
        self.watching.watch(me, IN_LINE_NOW)
    }
    /// One hold of the list, and then all may see what it has done.
    fn changes<H: MayAllocate, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut List<K, S>, &mut At<'_, WatchL>) -> (R, Comes),
    ) -> R {
        let (done, now) = self.list.with(at, |list, at| list.changes(at, f));
        if let Some(now) = now {
            self.watching.shows(at, now)
        }
        done
    }
    fn changes_at_a_drain<R>(
        &self,
        at: &mut At<'_, Drain>,
        f: impl FnOnce(&mut List<K, S>, &mut At<'_, WatchL>) -> (R, Comes),
    ) -> R {
        let (done, now) = self.list.with(at, |list, at| list.changes(at, f));
        if let Some(now) = now {
            Watching::shows_without_a_pause(&self.watching, at, now)
        }
        done
    }
    /// The entry goes, if it's still there, whoever has the turn. For the end of what it watches.
    fn loses(&self, at: &mut At<'_, Drain>, entry: &Ref<Entry<K, S>>) {
        // It's dropped after the hold.
        let _gone = self.changes_at_a_drain(at, |list, at| {
            let is_there = list.has(entry) || wrong!(AnOldEndTakesTheNewOne);
            (is_there.then(|| list.loses(entry.key, at)), Comes::Nothing)
        });
    }
    /// Nobody can take or add anything any more, and all its entries go: a few now, and the others as the running thread
    /// [finishes](crate::finishes) that. The caller had the last count that a program can reach, so nobody else calls this.
    pub fn ends(this: Ref<Self>, at: &mut At<'_, Drain>) {
        ends_in_parts(this, at)
    }
}
impl<K: Kind<S>, S: Sys> InParts<S> for Lookout<K, S> {
    const REST: usize = offset_of!(Self, rest);
    /// Some entries go. True if there may be more. For the end of the lookout: nobody can take or add anything then.
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        for _ in 0..A_FEW {
            let gone = self.changes_at_a_drain(at, |list, at| {
                let first = |list: &List<K, S>| list.all.first().map(|(key, _)| *key);
                while wrong!(AllThatIsWatchedGoesAtOnce)
                    && let Some(key) = first(list)
                {
                    drop(list.loses(key, at))
                }
                let gone = first(list).and_then(|key| list.loses(key, at));
                (gone, Comes::Nothing)
            });
            let Some(gone) = gone else {
                return false;
            };
            gone.entry.is_watched_no_more(at)
        }
        true
    }
}
/// Something whose end may be long. It goes on until nothing is left, and between two parts its thread may do something else.
trait InParts<S: Sys>: Pooled {
    /// Where its [`NextPart`] is. Bare: a count of bytes.
    const REST: usize;
    /// Some of it goes. True if there may be more.
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool;
}
/// There is one end of each, and nobody else calls this.
fn ends_in_parts<T: InParts<S>, S: Sys>(this: Ref<T>, at: &mut At<'_, Drain>) {
    let mut has_more = this.loses_a_few(at);
    while wrong!(AnEndIsOnePart) && has_more {
        has_more = this.loses_a_few(at)
    }
    if !has_more {
        return;
    }
    let raw = Keep::into_raw(this);
    // SAFETY: `into_raw` has kept the count, so the object is there until `goes_on` takes that. The whole object's pointer, moved to the
    // field.
    let errand = unsafe { raw.byte_add(T::REST).cast() };
    // SAFETY: there is one end, and it's on no list between its parts. It's valid until it runs, as above.
    unsafe { S::drain_list(|list| list.push_rest(errand)) }
}
/// The next part.
fn goes_on<T: InParts<S>, S: Sys>(errand: NonNull<Errand>, at: &mut At<'_, Drain>) {
    // SAFETY: only `ends_in_parts` pushes it, with a pointer from `into_raw` that has moved to this field, and this is called once for each
    // push.
    let this: Ref<T> = unsafe { Keep::from_raw(errand.byte_sub(T::REST).cast()) };
    if !wrong!(APartForgetsTheOthers) {
        ends_in_parts(this, at)
    } else {
        this.loses_a_few(at);
    }
}

/// All who watch one thing that ends, such as an open file. The thing has this, and so has each entry. **An entry holds what it watches and
/// never the open file,** or a file would stay open for as long as somebody watches it.
pub struct Onlookers<K: Kind<S>, S: Sys> {
    list: Locked<Theirs<K, S>, WatchL, S>,
    rest: NextPart,
    /// No other has it. So a personality can tell two files apart that had the same number one after the other.
    pub nr: Nr,
}
struct Theirs<K: Kind<S>, S: Sys> {
    all: Map<Ticket, Ref<Entry<K, S>>, S>,
    next: Ticket,
}
impl<K: Kind<S>, S: Sys> Law for Theirs<K, S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<K: Kind<S>, S: Sys> Pooled for Onlookers<K, S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<K: Kind<S>, S: Sys> Onlookers<K, S> {
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &'static Lookouts<K, S>,
    ) -> Result<Ref<Self>, TakeError> {
        let new = Onlookers {
            list: Locked::new(Theirs {
                all: Map::new(),
                next: Ticket(0),
            }),
            rest: NextPart::new(goes_on::<Self, S>),
            nr: Nr::new::<S>(),
        };
        Ref::new(at, &from.onlookers, new)
    }
    /// The thing has ended, and nobody can add an entry for it any more. They all go, wherever they are: a few now, and the others as the
    /// running thread [finishes](crate::finishes) that. The caller had the last count that a program can reach, so nobody else calls this.
    pub fn ends(this: Ref<Self>, at: &mut At<'_, Drain>) {
        ends_in_parts(this, at)
    }
}
impl<K: Kind<S>, S: Sys> InParts<S> for Onlookers<K, S> {
    const REST: usize = offset_of!(Self, rest);
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        for _ in 0..A_FEW {
            // One lock after the other: a lookout's list has the same level.
            let gone = self.list.with(at, |list, _| {
                let first = *list.all.first()?.0;
                list.all.remove(&first)
            });
            let Some(entry) = gone else {
                return false;
            };
            entry.of.loses(at, &entry)
        }
        true
    }
}
impl<K: Kind<S>, S: Sys> Entry<K, S> {
    /// For whoever plays the file.
    #[doc(hidden)]
    pub fn watched_by(&self) -> &Ref<Onlookers<K, S>> {
        &self.by
    }
    /// Its lookout doesn't have it any more, so nobody has to tell it of the end. That may have come first.
    fn is_watched_no_more<H: Level>(&self, at: &mut At<'_, H>) {
        // It's dropped after the hold.
        let _gone = (!wrong!(AnOldEntryStaysWithItsFile))
            .then(|| (self.by.list).with(at, |list, _| list.all.remove(&self.nth)));
    }
}
/// So many holds, and then whoever ends something may do something else. With what each one lets go they take about 4,000 steps, and
/// `a_part_of_an_end_is_short_however_many_were_watched` counts them.
const A_FEW: usize = if cfg!(test) { 1 } else { 32 };
impl<K: Kind<S>, S: Sys> List<K, S> {
    /// `f` says if an entry has come into the line. Then this says what is to be shown, if anybody can see a difference.
    fn changes<R>(
        &mut self,
        at: &mut At<'_, WatchL>,
        f: impl FnOnce(&mut Self, &mut At<'_, WatchL>) -> (R, Comes),
    ) -> (R, Option<Shown<There>>) {
        let (done, comes) = f(self, at);
        let is = There::from(self.line.starting_at(&Ticket(0)).is_some());
        (done, self.shown.becomes(is, comes))
    }
    /// `among` is the lookout that this is, with room for it.
    fn adds(
        &mut self,
        room: Vacant<K::Key, Kept<K, S>, S>,
        mut kept: Kept<K, S>,
        among: Option<Nested<K, S>>,
    ) {
        if let Some((inner, room)) = among
            && !wrong!(NobodyKnowsWhatIsInIt)
        {
            let nth = self.next_nested;
            self.next_nested = nth.next();
            self.nested.insert(room, nth, inner);
            self.many_nested = self.many_nested.saturating_add(1);
            kept.nested = Some(nth)
        }
        self.all.insert(room, kept.entry.key, kept);
        self.many = self.many.saturating_add(1);
        self.counts()
    }
    /// It waits nowhere any more, and is in no line.
    fn loses(&mut self, key: K::Key, at: &mut At<'_, WatchL>) -> Option<Kept<K, S>> {
        let kept = self.all.remove(&key)?;
        let waits = matches!(kept.place, Place::Out(_)) || !wrong!(WhoeverIsInLineWaitsNowhere);
        for gate in GATES.into_iter().filter(|_| waits) {
            K::Thing::withdraws(&kept.entry, gate, at)
        }
        if let Place::InLine(ticket) = kept.place {
            self.line.remove(&ticket);
        }
        if let Some(nth) = kept.nested
            && !wrong!(WhatHasGoneIsStillInIt)
        {
            // The entry has a count on it too, so this is never the last one.
            self.nested.remove(&nth);
            self.many_nested = self.many_nested.saturating_sub(1)
        }
        self.many = self.many.saturating_sub(1);
        self.counts();
        Some(kept)
    }
}

impl<K: Kind<S>, S: Sys> Turn<'_, K, S> {
    /// All memory for a new entry. Nothing of it is anywhere yet.
    ///
    /// It has a frame of its own, because what it moves around is large.
    #[inline(never)]
    fn has_room(
        &self,
        at: &mut At<'_, SizeL>,
        key: K::Key,
        (thing, by): (K::Thing, &Ref<Onlookers<K, S>>),
        asked: Asked<K, S>,
    ) -> Result<New<K, S>, NotAdded> {
        let of = self.of;
        if of.list.with(at, |list, _| list.all.get(&key).is_some()) {
            return Err(NotAdded::IsThere);
        }
        // Before anything is allocated, so that nobody else runs short of memory for it.
        if wrong!(WhoeverIsRefusedTakesMemory) {
            drop(Vacant::<K::Key, Kept<K, S>, S>::new(at))
        }
        let most = if wrong!(AContainerWatchesWithoutEnd) {
            usize::MAX
        } else {
            of.from.most
        };
        let one = Tally::one_more(&of.by, most).ok_or(NotAdded::TooMany)?;
        let entry = Entry {
            of: of.clone(),
            key,
            nth: by.list.with(at, |list, _| {
                let nth = list.next;
                list.next = nth.next();
                nth
            }),
            by: by.clone(),
            thing,
            places: Default::default(),
        };
        let entry = Ref::new(at, &of.from.entries, entry)?;
        let (room, place, there) = (Vacant::new(at), Vacant::new(at), Vacant::new(at));
        let inner = entry.thing.lookout();
        let among = inner.map(|inner| Vacant::new(at).map(|room| (inner.clone(), room)));
        let has_room =
            room.is_ok() && place.is_ok() && there.is_ok() && !matches!(among, Some(Err(_)));
        if wrong!(AnEntryWithoutRoomStays) && !has_room {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            mem::forget(entry.clone())
        }
        let (room, place, there) = (room?, place?, there?);
        let kept = Kept {
            entry,
            asked,
            is_asked: true,
            place: Place::Out(place),
            heard: None,
            nested: None,
            _one: one,
        };
        Ok(New {
            kept,
            room,
            there,
            among: among.transpose()?,
        })
    }
    /// Something is watched from now on, until `by` ends. All memory for it is taken here. Nobody ends `by` meanwhile.
    pub fn adds(
        &self,
        at: &mut At<'_, SizeL>,
        key: K::Key,
        (thing, by): (K::Thing, &Ref<Onlookers<K, S>>),
        asked: Asked<K, S>,
    ) -> Result<Ref<Entry<K, S>>, NotAdded> {
        let Turn { of, me } = self;
        let New {
            kept,
            room,
            there,
            among,
        } = self.has_room(at, key, (thing, by), asked)?;
        let entry = kept.entry.clone();
        let inner = among.as_ref().map(|(inner, _)| inner.clone());
        // All that takes memory or a wait is over. This is only holds.
        let puts = |at: &mut At<'_, Drain>| {
            by.list.with(at, |list, _| {
                list.all.insert(there, entry.nth, entry.clone());
            });
            if let Some((inner, _)) = &among
                && !wrong!(NobodyKnowsWhoWatchesIt)
            {
                (inner.list).with(at, |list, _| {
                    list.own.get_or_insert_with(|| by.clone());
                });
            }
            let ((), now) = of.list.with(at, |list, at| {
                list.changes(at, |list, at| {
                    list.adds(room, kept, among);
                    ((), list.moves(key, at))
                })
            });
            now
        };
        let now = match &inner {
            None => puts(&mut at.lend()),
            Some(inner) => (of.from.shape).puts(at, me, (*of, inner), puts)?,
        };
        // Whoever hears of it does so after the shape's lock, or everybody who wants that would wait for them.
        if let Some(now) = now {
            of.watching.shows(at, now)
        }
        Ok(entry)
    }
    /// The one with this key.
    pub fn entry(&self, at: &mut At<'_, SizeL>, key: K::Key) -> Option<Ref<Entry<K, S>>> {
        (self.of.list).with(at, |list, _| Some(list.all.get(&key)?.entry.clone()))
    }
    /// Something else counts for it from now on, and all that is there is news.
    pub fn asks_anew(
        &self,
        at: &mut At<'_, SizeL>,
        key: K::Key,
        asked: Asked<K, S>,
    ) -> Result<(), NotThere> {
        self.of.changes(at, |list, at| {
            let Some(kept) = list.all.get_mut(&key) else {
                return (Err(NotThere), Comes::Nothing);
            };
            let heard = kept.heard.filter(|_| wrong!(WhoeverAsksAnewHasHeard));
            (kept.asked, kept.is_asked, kept.heard) = (asked, true, heard);
            (Ok(()), list.moves(key, at))
        })
    }
    pub fn removes(&self, at: &mut At<'_, SizeL>, key: K::Key) -> Result<(), NotThere> {
        let gone = self
            .of
            .changes(at, |list, at| (list.loses(key, at), Comes::Nothing));
        gone.ok_or(NotThere)?.entry.is_watched_no_more(at);
        Ok(())
    }
    /// What is in line now is for a call that begins now.
    pub fn begins(&self, at: &mut At<'_, SizeL>) -> Way {
        let end = self.of.list.with(at, |list, _| list.next);
        let from = Ticket(0);
        Way { from, end }
    }
    /// The next one, with what its thing says at this moment. One that has nothing any more leaves the line.
    ///
    /// `None` is the end of the way. Then everybody can see it if the line is empty, whoever has emptied it.
    pub fn next(&self, at: &mut At<'_, SizeL>, way: &mut Way) -> Option<Taken<K, S>> {
        let of = self.of;
        loop {
            let found = of.changes(at, |list, at| {
                let first = list.line.starting_at(&way.from).map(|(t, key)| (*t, *key));
                let first = first.filter(|(ticket, _)| *ticket < way.end || wrong!(AWayHasNoEnd));
                let Some((ticket, key)) = first else {
                    return (None, Comes::Nothing);
                };
                way.from = ticket.next();
                let taken = list.takes(ticket, key, at);
                let comes = match taken {
                    Some(_) => Comes::Nothing,
                    None => list.moves(key, at),
                };
                (Some(taken), comes)
            });
            if let Some(taken) = found? {
                return Some(taken);
            }
        }
    }
    /// Its copy is out.
    pub fn settles(&self, at: &mut At<'_, SizeL>, taken: Taken<K, S>) {
        self.of.changes(at, |list, at| {
            // The end of what it watches can come at any time, and nobody else has the turn.
            let is_there = list.has(&taken.entry);
            let comes = is_there.then(|| list.settles(&taken, at));
            ((), comes.unwrap_or(Comes::Nothing))
        })
    }
}
impl<K: Kind<S>, S: Sys> List<K, S> {
    fn takes(
        &mut self,
        ticket: Ticket,
        key: K::Key,
        at: &mut At<'_, WatchL>,
    ) -> Option<Taken<K, S>> {
        let kept = must(self.all.get(&key), "whoever is in line has a key");
        let mut heard = [Times(0); MOST];
        let (mut signs, mut is_news) = (None, false);
        for (gate, now) in GATES.into_iter().zip(&mut heard) {
            *now = kept.heard.map(|heard| gate.of(&heard)).unwrap_or_default();
            let thing = &kept.entry.thing;
            let Some(counts) = thing.counts(gate, kept.asked.counts) else {
                continue;
            };
            let saw = thing.looks(gate, at, counts);
            if saw.sight.there == There::Nothing {
                continue;
            }
            is_news |= kept.awaits(gate).is_met(saw.sight);
            *now = saw.sight.news;
            signs = match signs {
                Some(first) if wrong!(OnlyTheFirstGateIsTold) => Some(first),
                Some(first) => Some(first | saw.signs),
                None => Some(saw.signs),
            }
        }
        Some(Taken {
            data: kept.asked.data,
            signs: signs.filter(|_| is_news)?,
            entry: kept.entry.clone(),
            ticket,
            heard,
        })
    }
    fn settles(&mut self, taken: &Taken<K, S>, at: &mut At<'_, WatchL>) -> Comes {
        let key = taken.entry.key;
        let kept = must(self.all.get_mut(&key), "it was just there");
        match kept.asked.after {
            After::Stays if wrong!(WhoeverIsTakenStaysInFront) => return Comes::Nothing,
            After::Stays => {
                // To the end. It may have left the line since, and come back.
                if matches!(kept.place, Place::InLine(ticket) if ticket == taken.ticket) {
                    let (room, _) = must(self.line.take(&taken.ticket), IN_LINE);
                    kept.place = Place::InLine(self.next);
                    self.line.insert(room, self.next, key);
                    self.next = self.next.next()
                }
                return Comes::Nothing;
            }
            After::WaitsForNewer if wrong!(AnEdgeIsTakenTwice) => return Comes::Nothing,
            After::WaitsForNewer if wrong!(TheNewsIsTakenAtTheEnd) => {
                let entry = &kept.entry;
                let now = GATES.map(|gate| {
                    let counts = entry.thing.counts(gate, kept.asked.counts);
                    let saw = counts.map(|counts| entry.thing.looks(gate, at, counts));
                    saw.map_or(gate.of(&taken.heard), |saw| saw.sight.news)
                });
                kept.heard = Some(now)
            }
            After::WaitsForNewer => kept.heard = Some(taken.heard),
            After::WaitsToBeAsked => kept.is_asked = wrong!(OneShotFiresAgain),
        }
        self.moves(key, at)
    }
}
/// For the model.
#[cfg(test)]
impl<K: Kind<S>, S: Sys> Lookout<K, S> {
    /// Whose it is.
    pub fn held(&self) -> Ref<Tally<S>> {
        self.by.clone()
    }
    /// What everybody may see is what is there. Nobody may be on the way.
    pub fn check(&self, at: &mut At<'_, carrick_sync::Top>) {
        let is = self.list.with(at, |list, _| list.shown);
        let shown = self.watching.reads(at);
        assert_eq!(shown, is, "what a lookout shows isn't what is there")
    }
}
#[cfg(test)]
impl<K: Kind<S>, S: Sys> Taken<K, S> {
    pub fn heard(&self) -> Times {
        Nth::First.of(&self.heard)
    }
}
