//! The names of a tree in memory (`DESIGN.md` 4.11, and the plan on #5439, section 2): who has which name, and what is in which folder.
//!
//! **One lock has all names of a tree,** and each change is one hold of it. So nobody ever sees half of one.
//!
//! **A rename needs no memory but for the new name.** What it takes out of one folder brings the room for the other one.
//!
//! **Whoever renames a folder has the turn "a folder moves",** also inside of one folder. Only then does the name still mean what it meant when
//! they climbed from the target to the top. Two renames inside of one folder could give the name to a folder above the target meanwhile.
//!
//! **A folder that is removed leaves [`All::folders`] in the same hold.** So nobody puts a name into it, and a number never comes again.
//!
//! **The order of each answer:** first what is missing, taken or impossible, then the personality's look, and then "there are names in it". So a look
//! can say something else about a folder with names.
//!
//! The model in `tests/model` runs this file, with names of one letter.
use super::{
    Attr, ChangeEnd, EntryNr, FileEnd, FileId, FileNr, HasNames, IfThere, Kind, Look, LookAtChange,
    LookAtMove, Mapped, Mark, MayGetAName, NewTimes, Notes, OwnerBytes, Seen, SeenMove, SeenNew,
    SeenNode, SeenThere, Stamps, Times, TreeId, WallTime, WasRead, Whose,
    attributes::{Attributes, Record},
    wrong,
};
use carrick_kernel::parts::{Ends, Portions};
use carrick_mem::{Bytes, Map, Maps, MemObject, Pool, Pooled, Ref, Share, Sys, TakeError, Vacant};
use carrick_sync::{
    At, AtomU64, Current, Drain, Law, Level, Locked, MayAllocate, MayWaitForever, Mutex, NameL,
    ObjectL, TreeL, Until,
};
use carrick_wire::{Ticks, must, stop};
use core::{cmp::Ordering, sync::atomic::Ordering::Relaxed};

/// By which entry a root was opened: none.
pub const NO_ENTRY: EntryNr = EntryNr(0);

/// A name as the maps have it. Whoever looks for one needn't have it in that form.
pub trait Called: Ord + Clone + Send + Sync + 'static {
    type Asked<'a>: Copy;
    /// Who looks for this very name asks for that.
    fn asked(&self) -> Self::Asked<'_>;
    /// How what somebody asks for stands to this one, in the order of the maps.
    fn against(&self, asked: Self::Asked<'_>) -> Ordering;
    /// Can one name be written in more than one way, such as in small letters and large ones?
    fn has_letters(&self) -> bool {
        false
    }
    /// For two that are one name: are they written alike?
    fn is_written_as(&self, _other: &Self) -> bool {
        true
    }
}
/// Which entry somebody means.
#[derive(Clone, Copy)]
pub enum Aim<'a, N: Called> {
    Name(FileNr, N::Asked<'a>),
    /// Wherever it is by now.
    Entry(EntryNr),
}

/// The file itself. It lives as long as a name or an open node of it.
pub struct File<S: Sys> {
    pub nr: FileNr,
    pub kind: Kind,
    pub has: Inside<S>,
    kept: Locked<Kept<S>, ObjectL, S>,
    /// When it was last read, if that is its [newest](Times::newest_read) time, and [`NEVER`] if not. So most readers see here that they have
    /// nothing to do, and take no lock.
    ///
    /// Only a hold of `kept` sets it, the one in which a time changes.
    ///
    /// Bare: an atom has only numbers. It's a [`WallTime`].
    newest_read: S::U64,
}
/// Every other time is later.
const NEVER: WallTime = WallTime(i64::MIN);
/// What is in it.
pub enum Inside<S: Sys> {
    /// It's a folder, whose names are elsewhere, or a device.
    Nothing,
    /// A file has bytes. They have locks of their own, and nobody asks for those before the others here.
    Bytes(Ref<MemObject<S>>),
    /// A link leads somewhere, and always there.
    Way(Ref<Way<S>>),
}
/// Where a link leads.
pub struct Way<S: Sys> {
    pub way: Bytes<S>,
    /// It counts as long as the link is there.
    pub _share: Option<Share<S>>,
}
impl<S: Sys> Pooled for Way<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
struct Kept<S: Sys> {
    times: Times,
    /// The last [touch through a mapping](MemObject::last_touch) that `times` knows of.
    touched: Ticks,
    /// Bare: how many names it has. A folder has 2, and 1 for each folder in it.
    links: u32,
    runnable: bool,
    /// Of each personality.
    owners: [OwnerBytes; 2],
    /// Only a look has them, in the tree's own hold.
    notes: Notes,
    /// For a folder that has been removed: where it was. On Linux `..` goes on there, also if that one has been removed since. So this keeps it, and
    /// that one in turn keeps the one above it.
    was_in: Option<Opened<S>>,
    /// A folder has it from its first day, because its end can't ask for memory.
    way_up: Option<Ref<WayUp<S>>>,
    attributes: Option<Ref<Record<S>>>,
    /// It counts for its container until it goes.
    share: Option<Share<S>>,
    /// The place of its last name among the tree's files. Whoever still has the file keeps that place with it *(asked: a tmpfs of Linux 6.12)*. A file
    /// that never had a name has one here from its beginning.
    place: Option<Share<S>>,
    /// Whether a file without a name may still get its first one. Only who made it so says that, and the first name takes it away.
    later: MayGetAName,
}
/// What a removed folder has kept goes with it, and that may be the last one that keeps another removed folder. So each of them is a part of its own,
/// however many there are.
struct Above<S: Sys>(Locked<KeepsOne<S>, ObjectL, S>);
struct KeepsOne<S: Sys>(Option<Opened<S>>);
type WayUp<S> = Portions<Above<S>, S>;
impl<S: Sys> Law for KeepsOne<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Ends<S> for Above<S> {
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        // It's dropped after the hold, and ends as this thread's next errand.
        let _above = self.0.with(at, |it, _| it.0.take());
        false
    }
}
impl<S: Sys> Law for Kept<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Kept<S> {
    fn owner(&mut self, whose: Whose) -> &mut OwnerBytes {
        let [first, second] = &mut self.owners;
        match whose {
            Whose::First => first,
            Whose::Second if wrong!(BothHaveTheSameBytes) => first,
            Whose::Second => second,
        }
    }
    fn stamp(&mut self, new: NewTimes) {
        self.times = self.times.with(new)
    }
}
impl<S: Sys> Pooled for File<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let (above, way_up, attributes) = (self.kept).with(at, |kept, _| {
            (
                kept.was_in.take(),
                kept.way_up.take(),
                kept.attributes.take(),
            )
        });
        // There may be thousands of them.
        if let Some(attributes) = attributes
            && !wrong!(AttributesEndAtOnce)
        {
            Portions::ends_later(attributes)
        }
        if let (Some(above), Some(way_up)) = (above, way_up)
            && !wrong!(TheWayUpEndsAtOnce)
        {
            way_up.0.with(at, |it, _| it.0 = Some(above));
            Portions::ends_later(way_up)
        }
    }
}
/// Where files come from.
pub struct Files<S: Sys> {
    files: Pool<File<S>>,
    ways_up: Pool<WayUp<S>>,
    attributes: Attributes<S>,
}
impl<S: Sys> Files<S> {
    pub const fn new() -> Self {
        Files {
            files: Pool::new::<S>(),
            ways_up: Pool::new::<S>(),
            attributes: Attributes::new(),
        }
    }
}
/// What a new file is, before anybody knows of it.
#[derive(Clone, Copy)]
pub struct Begins {
    pub kind: Kind,
    pub runnable: bool,
    pub owner: OwnerBytes,
    pub stamps: Stamps,
}
impl<S: Sys> File<S> {
    fn new(
        nr: FileNr,
        (its, whose): (Begins, Whose),
        has: Inside<S>,
        way_up: Option<Ref<WayUp<S>>>,
    ) -> File<S> {
        let mut kept = Kept {
            times: Times::all(WallTime(0)),
            touched: Ticks(0),
            links: if its.kind == Kind::Folder { 2 } else { 1 },
            runnable: its.runnable,
            owners: [OwnerBytes::ZERO; 2],
            notes: Notes::new(),
            was_in: None,
            way_up,
            attributes: None,
            share: None,
            place: None,
            later: MayGetAName::No,
        };
        *kept.owner(whose) = its.owner;
        kept.stamp(its.stamps.node);
        File {
            nr,
            kind: its.kind,
            has,
            newest_read: S::U64::new(as_bits(kept.times.newest_read())),
            kept: Locked::new(kept),
        }
    }
    fn id(&self, tree: TreeId) -> FileId {
        FileId {
            tree,
            nr: self.nr.0,
        }
    }
    /// It needs no lock of the tree. The length is one that the file has now, and a write or a cut that goes on may be in it or not.
    pub fn attr<H: Level>(&self, at: &mut At<'_, H>, tree: TreeId, whose: Whose) -> Attr {
        let size = match &self.has {
            Inside::Bytes(data) if !wrong!(ALookSeesNoSize) => data.length_at_a_glance(),
            Inside::Way(way) if !wrong!(ANewLinkHasNoSize) => way.way.len() as u64,
            Inside::Bytes(_) | Inside::Way(_) | Inside::Nothing => 0,
        };
        self.kept.with(at, |kept, _| {
            self.hears_of_touches(kept);
            Attr {
                id: self.id(tree),
                kind: self.kind,
                size,
                links: kept.links,
                times: kept.times,
                runnable: kept.runnable,
                owner: *kept.owner(whose),
            }
        })
    }
    /// A program that writes through a mapping leaves the time at the file's object, and no more, because its touch has other locks. Whoever looks at
    /// the record or changes it takes that time over first. So one that is set by hand later stays.
    fn hears_of_touches(&self, kept: &mut Kept<S>) {
        let last = match &self.has {
            Inside::Bytes(data) => data.last_touch(),
            Inside::Way(_) | Inside::Nothing => return,
        };
        if last > kept.touched {
            kept.touched = last;
            let then = Some(S::wall_at(last));
            kept.stamp(NewTimes {
                written: then,
                changed: then,
                ..NewTimes::default()
            })
        }
    }
    /// Something in it has changed.
    pub fn stamps<H: Level>(&self, at: &mut At<'_, H>, new: NewTimes) {
        self.changes(at, |kept| kept.stamp(new))
    }
    /// Whether a program has a part of it mapped.
    fn mapped(&self) -> Mapped {
        match &self.has {
            Inside::Bytes(data) => match data.is_mapped() {
                Maps::Somebody if !wrong!(ALookSeesNoMapping) => Mapped::Yes,
                Maps::Somebody | Maps::Nobody => Mapped::No,
            },
            Inside::Way(_) | Inside::Nothing => Mapped::No,
        }
    }
    /// Every change goes this way, so none of them forgets those who read.
    fn changes<H: Level>(&self, at: &mut At<'_, H>, f: impl FnOnce(&mut Kept<S>)) {
        let newest = self.kept.with(at, |kept, _| {
            if !wrong!(ATimeByHandForgetsTheTouch) {
                self.hears_of_touches(kept)
            }
            f(kept);
            let newest = as_bits(kept.times.newest_read());
            let is_forgotten = newest == as_bits(None) && wrong!(AChangeForgetsTheReaders);
            if !is_forgotten && !wrong!(ReadersHearOfItAfterTheHold) {
                self.newest_read.store(newest, Relaxed)
            }
            newest
        });
        if wrong!(ReadersHearOfItAfterTheHold) {
            self.newest_read.store(newest, Relaxed)
        }
    }
    /// Whether a program may have written through a mapping since then. The record may know of that already, so this only says that it must be asked.
    fn is_touched_since(&self, time: WallTime) -> bool {
        match &self.has {
            Inside::Bytes(data) => {
                let last = data.last_touch();
                last > Ticks(0) && S::wall_at(last) >= time && !wrong!(AReaderSeesNoTouch)
            }
            Inside::Way(_) | Inside::Nothing => false,
        }
    }
    /// Somebody has read it. Mostly this is one look at the clock, and one at a number.
    pub fn was_read<H: Level>(&self, at: &mut At<'_, H>, by: &WasRead<'_>) {
        let newest = Some(WallTime(self.newest_read.load(Relaxed).cast_signed()));
        let newest = newest.filter(|time| *time != NEVER && !self.is_touched_since(*time));
        if !by.moves(newest, (by.now)()) {
            return;
        }
        self.changes(at, |kept| {
            // Somebody may have been here meanwhile. And whoever comes later never brings an older time, so the clock is asked once more.
            let now = (by.now)();
            if by.moves(kept.times.newest_read(), now) || wrong!(AReaderLooksOnlyOnce) {
                kept.stamp(read_at(now))
            }
        })
    }
    /// What personalities have written beside its bytes, once there is something.
    pub fn attributes<H: Level>(&self, at: &mut At<'_, H>) -> Option<Ref<Record<S>>> {
        self.kept.with(at, |kept, _| kept.attributes.clone())
    }
    /// It had none. Whoever calls has the tree's hold.
    pub fn gets_attributes(&self, at: &mut At<'_, TreeL>, its: Ref<Record<S>>) {
        self.changes(at, |kept| kept.attributes = Some(its))
    }
    /// One name less or one more, or for a folder one folder in it.
    fn links<H: Level>(&self, at: &mut At<'_, H>, more: Links, stamp: NewTimes) {
        self.changes(at, |kept| {
            kept.stamp(stamp);
            kept.links = match more {
                Links::OneLess => kept.links.saturating_sub(1),
                Links::Same => kept.links,
                Links::OneMore => kept.links.saturating_add(1),
            }
        })
    }
}
/// Bare: an atom has only numbers.
fn as_bits(newest_read: Option<WallTime>) -> u64 {
    newest_read.unwrap_or(NEVER).0.cast_unsigned()
}
pub fn read_at(now: WallTime) -> NewTimes {
    NewTimes {
        read: Some(now),
        ..NewTimes::default()
    }
}
#[derive(Clone, Copy)]
enum Links {
    OneLess,
    Same,
    OneMore,
}
impl Links {
    /// For a folder that gets or loses something of this kind.
    fn of(self, kind: Kind) -> Links {
        match kind {
            Kind::Folder => self,
            Kind::File | Kind::Link | Kind::Special => Links::Same,
        }
    }
}
/// What somebody has opened, and by which of its names.
pub struct Opened<S: Sys> {
    pub entry: EntryNr,
    pub file: Ref<File<S>>,
}
impl<S: Sys> Clone for Opened<S> {
    fn clone(&self) -> Self {
        Opened {
            entry: self.entry,
            file: self.file.clone(),
        }
    }
}
/// A name in a folder.
type Place<N> = (FileNr, N);

struct Entry<S: Sys> {
    mark: Mark,
    is: Opened<S>,
    /// What the name takes, and its place among the tree's files. Each name has one, also each of one file: link(2) says ENOSPC.
    place: Option<Share<S>>,
}
struct Folder<N: Called, S: Sys> {
    /// Only its number: a folder never keeps the one above it. The root's is the root.
    above: FileNr,
    itself: Opened<S>,
    names: Map<N, Entry<S>, S>,
    list: Map<Mark, N, S>,
    next: Mark,
}
impl<N: Called, S: Sys> Folder<N, S> {
    fn new(above: FileNr, itself: Opened<S>) -> Self {
        Folder {
            above,
            itself,
            names: Map::new(),
            list: Map::new(),
            next: behind(Mark::FIRST),
        }
    }
    fn has_names(&self) -> bool {
        self.names.first().is_some()
    }
    /// The next place in its list.
    fn mark(&mut self) -> Mark {
        let mark = self.next;
        self.next = behind(mark);
        mark
    }
}
/// A mark only grows, by one for each name that comes. So it never comes round.
pub fn behind(mark: Mark) -> Mark {
    let next = mark.get().saturating_add(1);
    Mark::at(next.min(Mark::LAST.get()))
}
struct All<N: Called, S: Sys> {
    folders: Map<FileNr, Folder<N, S>, S>,
    places: Map<EntryNr, Place<N>, S>,
    next_file: FileNr,
    next_entry: EntryNr,
}
impl<N: Called, S: Sys> Law for All<N, S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Room for one name.
struct Room<N: Called, S: Sys> {
    name: Vacant<N, Entry<S>, S>,
    list: Vacant<Mark, N, S>,
}
/// Where an entry was, with the room for that.
type ItsPlace<N, S> = (Vacant<EntryNr, Place<N>, S>, Place<N>);
/// What has left the maps. Whoever took it out drops it after the hold.
struct Gone<N: Called, S: Sys> {
    _entry: Entry<S>,
    _room: Option<Room<N, S>>,
    _place: Option<ItsPlace<N, S>>,
    _folder: Option<Folder<N, S>>,
}
/// What had a name before, with the room that the new one didn't need.
type Replaced<N, S> = (Option<Room<N, S>>, Entry<S>);
/// All that something new needs. It comes before the hold.
struct Needs<N: Called, S: Sys> {
    name: N,
    room: Room<N, S>,
    place: Vacant<EntryNr, Place<N>, S>,
    folder: Option<Vacant<FileNr, Folder<N, S>, S>>,
    file: Ref<File<S>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Was {
    Made,
    There,
}
/// Is there more to do?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Left {
    Nothing,
    More,
}
/// Whoever renames has the turn, or not.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    IsTheirs,
    IsNobodys,
}
/// Why a rename hasn't happened.
enum Stays {
    /// It's a folder, so whoever moves it needs the turn.
    NeedsTheTurn,
    Because(ChangeEnd),
}
impl<E: Into<ChangeEnd>> From<E> for Stays {
    fn from(why: E) -> Stays {
        Stays::Because(why.into())
    }
}
/// What a rename has to do.
enum Goes<N> {
    /// It has that name already.
    Nowhere,
    /// It has that name, and is written otherwise.
    IntoOtherLetters(Place<N>),
    From(Place<N>),
}
/// A rename, as a tree gets it.
pub struct Moves<'a, N: Called> {
    pub from: Aim<'a, N>,
    pub folder: FileNr,
    pub name: N,
    pub there: IfThere,
    pub stamps: Stamps,
    pub whose: Whose,
}
/// One more name for a file that has one, as a tree gets it.
pub struct Another<N: Called, S: Sys> {
    pub file: Ref<File<S>>,
    pub folder: FileNr,
    pub name: N,
    pub stamps: Stamps,
    pub whose: Whose,
}
/// What a new file counts.
pub struct Shares<S: Sys> {
    pub file: Option<Share<S>>,
    /// As of each other name that it gets.
    pub name: Option<Share<S>>,
}
/// Which name a file gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gets {
    /// The file has a place among those of its tree already, and the name takes that one.
    ItsFirst,
    OneMore,
}
/// The tree has as many files as it may have.
#[derive(Clone, Copy, Debug)]
pub struct Full;
impl From<Full> for ChangeEnd {
    fn from(_: Full) -> ChangeEnd {
        ChangeEnd::NoRoom
    }
}
/// Whether there is room for a new name in the place of this one.
pub type RoomFor<'a, N> = dyn Fn(&N) -> Result<(), Full> + 'a;
/// What one hold goes over.
#[derive(Clone, Copy)]
pub struct Few {
    /// Bare: so many folders on the way to the top.
    pub climbs: usize,
    /// Bare: so many names of a list.
    pub lists: usize,
    /// Bare: so many records in one part of a tree's end. Each has a hold of its own.
    pub ends: usize,
}
/// One name of a list.
pub struct Lists<'a, N, S: Sys> {
    pub name: &'a N,
    pub file: &'a File<S>,
    /// Behind this name.
    pub mark: Mark,
}

/// Gets each name of a list, in the tree's hold.
pub type EachOne<'a, N, S> = dyn FnMut(&mut At<'_, TreeL>, Lists<'_, N, S>) + 'a;

pub struct Names<N: Called, S: Sys> {
    pub id: TreeId,
    all: Locked<All<N, S>, TreeL, S>,
    /// "A folder moves."
    moves: Mutex<(), NameL, S>,
    files: &'static Files<S>,
    few: Few,
}
impl<N: Called, S: Sys> All<N, S> {
    /// The name by which the maps have it, for an entry that is there.
    fn place(&self, of: &Aim<'_, N>) -> Result<Place<N>, ChangeEnd> {
        match *of {
            Aim::Name(nr, name) => {
                let folder = self.folders.get(&nr).ok_or(ChangeEnd::FolderGone)?;
                let found = folder.names.find(|it| it.against(name));
                let (name, _) = found.ok_or(ChangeEnd::Missing)?;
                Ok((nr, name.clone()))
            }
            Aim::Entry(nr) => self.places.get(&nr).cloned().ok_or(ChangeEnd::Missing),
        }
    }
    /// What is there, and the folder that it's in.
    fn at(&self, (folder, name): &Place<N>) -> Option<(&Entry<S>, &Folder<N, S>)> {
        let folder = self.folders.get(folder)?;
        Some((folder.names.get(name)?, folder))
    }
    fn has_names(&self, file: &File<S>) -> HasNames {
        match file.kind {
            Kind::Folder if self.folders.get(&file.nr).is_some_and(Folder::has_names) => {
                HasNames::Yes
            }
            Kind::File | Kind::Folder | Kind::Link | Kind::Special => HasNames::No,
        }
    }
    /// Takes a name out, and nothing else of the entry.
    fn takes(&mut self, (folder, name): &Place<N>) -> Option<(Room<N, S>, Entry<S>)> {
        let folder = self.folders.get_mut(folder)?;
        let (name, entry) = folder.names.take(name)?;
        let (list, _) = must(folder.list.take(&entry.mark), "each name is listed");
        Some((Room { name, list }, entry))
    }
    /// An entry goes for good.
    fn forgets(
        &mut self,
        at: &mut At<'_, TreeL>,
        room: Option<Room<N, S>>,
        mut entry: Entry<S>,
        stamp: NewTimes,
    ) -> Gone<N, S> {
        let file = &entry.is.file;
        let folder = match file.kind {
            Kind::Folder if !wrong!(ARemovedFolderTakesAName) => self.folders.remove(&file.nr),
            Kind::File | Kind::Folder | Kind::Link | Kind::Special => None,
        };
        let above = folder
            .as_ref()
            .and_then(|folder| self.folders.get(&folder.above))
            .filter(|_| !wrong!(ARemovedFolderForgetsWhereItWas))
            .map(|above| above.itself.clone());
        file.changes(at, |kept| {
            kept.stamp(stamp);
            kept.was_in = above;
            kept.links = match file.kind {
                Kind::Folder => 0,
                Kind::File | Kind::Link | Kind::Special => kept.links.saturating_sub(1),
            };
            if kept.links == 0 && !wrong!(WhatHasNoNameIsNoFile) {
                kept.place = entry.place.take()
            }
        });
        Gone {
            _room: room,
            _place: self.places.take(&entry.is.entry),
            _folder: folder,
            _entry: entry,
        }
    }
    /// What has this name keeps its entry and its place in the list, and is written as `name` says.
    fn writes_anew(&mut self, folder: FileNr, name: &N) {
        let Some(its) = self.folders.get_mut(&folder) else {
            return;
        };
        let Some((room, entry)) = its.names.take(name) else {
            return;
        };
        let (mark, nr) = (entry.mark, entry.is.entry);
        its.names.insert(room, name.clone(), entry);
        if let Some(listed) = its.list.get_mut(&mark) {
            *listed = name.clone()
        }
        if let Some((_, called)) = self.places.get_mut(&nr) {
            *called = name.clone()
        }
    }
    /// Puts an entry into a folder that is there. If the name is taken, this gives back what had it, and the name keeps its place in the list. So
    /// whoever goes through that finds the name once, whatever it means by then.
    fn puts(
        &mut self,
        room: Room<N, S>,
        (folder, name): Place<N>,
        mut entry: Entry<S>,
    ) -> Option<Replaced<N, S>> {
        let (nr, file, kind) = (entry.is.entry, entry.is.file.nr, entry.is.file.kind);
        let its = self.folders.get_mut(&folder);
        let its = must(its, "whoever puts has looked");
        let replaced = if let Some(old) = its.names.get_mut(&name)
            && !wrong!(AReplacedNameIsListedAnew)
        {
            entry.mark = old.mark;
            Some((Some(room), core::mem::replace(old, entry)))
        } else {
            entry.mark = its.mark();
            its.list.insert(room.list, entry.mark, name.clone());
            let old = its.names.insert(room.name, name.clone(), entry);
            // Only with the mistake is there an old one here.
            old.map(|old| {
                its.list.remove(&old.mark);
                (None, old)
            })
        };
        // The map still has the old name as its key.
        if replaced.is_some() && name.has_letters() && !wrong!(AReplacedNameKeepsItsLetters) {
            self.writes_anew(folder, &name)
        }
        if let Some(place) = self.places.get_mut(&nr)
            && !wrong!(ARenameForgetsWhereItHasPutIt)
        {
            *place = (folder, name)
        }
        if kind == Kind::Folder
            && let Some(its) = self.folders.get_mut(&file)
            && !wrong!(AFolderIsStillWhereItWas)
        {
            its.above = folder
        }
        replaced
    }
}
impl<N: Called, S: Sys> Names<N, S> {
    /// Bare: about how many bytes there are for each file. [Its names](Names::each_name) count beside that.
    pub fn each(kind: Kind) -> usize {
        let any = size_of::<File<S>>();
        match kind {
            Kind::Folder if !wrong!(AFolderIsNoMoreThanAFile) => any
                .saturating_add(size_of::<(FileNr, Folder<N, S>)>())
                .saturating_add(size_of::<WayUp<S>>()),
            Kind::File | Kind::Folder | Kind::Link | Kind::Special => any,
        }
    }

    /// A tree with a root and nothing else.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        id: TreeId,
        files: &'static Files<S>,
        few: Few,
        (root, whose): (Begins, Whose),
    ) -> Result<(Self, Ref<File<S>>), TakeError> {
        let room = Vacant::new(at)?;
        let file = Ref::new(
            at,
            &files.files,
            File::new(FileNr::ROOT, (root, whose), Inside::Nothing, None),
        )?;
        let itself = Opened {
            entry: NO_ENTRY,
            file: file.clone(),
        };
        let mut folders = Map::new();
        folders.insert(room, FileNr::ROOT, Folder::new(FileNr::ROOT, itself));
        let all = All {
            folders,
            places: Map::new(),
            next_file: FileNr::ROOT.next(),
            next_entry: EntryNr(1),
        };
        let names = Names {
            id,
            all: Locked::new(all),
            moves: Mutex::new(()),
            files,
            few,
        };
        Ok((names, file))
    }
    pub fn attributes(&self) -> &'static Attributes<S> {
        &self.files.attributes
    }
    pub fn few(&self) -> Few {
        self.few
    }
    /// What a look sees of a file, and of the notes that it may change.
    fn sees<R>(
        &self,
        at: &mut At<'_, TreeL>,
        (entry, file, names): (EntryNr, &File<S>, HasNames),
        whose: Whose,
        look: impl FnOnce(&mut At<'_, TreeL>, SeenNode<'_>) -> R,
    ) -> R {
        let attr = file.attr(at, self.id, whose);
        let mut notes = Notes::new();
        // Nobody misses them: only a look has them, and this hold is the tree's.
        file.changes(at, |kept| core::mem::swap(&mut kept.notes, &mut notes));
        let said = look(
            at,
            SeenNode {
                attr: &attr,
                entry: (entry != NO_ENTRY).then_some(entry),
                names,
                mapped: file.mapped(),
                notes: Some(&mut notes),
            },
        );
        file.changes(at, |kept| core::mem::swap(&mut kept.notes, &mut notes));
        said
    }
    /// What a look sees of an entry, or of a name that is free. Then it's what will have it.
    fn shows(
        &self,
        at: &mut At<'_, TreeL>,
        folder: &Folder<N, S>,
        node: Result<(&Opened<S>, HasNames), SeenNew<'_>>,
        whose: Whose,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let attr = folder.itself.file.attr(at, self.id, whose);
        let folder = Some(&attr);
        match node {
            Ok((it, names)) => self.sees(at, (it.entry, &it.file, names), whose, |at, node| {
                let (node, new) = (Some(node), None);
                look(at, Seen { folder, node, new })
            })?,
            Err(new) => {
                let (node, new) = (None, Some(new));
                look(at, Seen { folder, node, new })?
            }
        }
        Ok(())
    }

    /// Opens what has the name, or makes something that has it. One hold decides, so nobody ever hears "it's there" and then "it isn't".
    ///
    /// `room` is asked in the hold, and only for something new. So what is there can be opened in a full tree too, and nobody else ever finds it full
    /// because of that.
    pub fn make<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        (folder, name): Place<N>,
        (new, whose, has): (Begins, Whose, Inside<S>),
        room: &dyn Fn() -> Result<Shares<S>, Full>,
        look: &mut Look<'_>,
    ) -> Result<(Was, Opened<S>), ChangeEnd> {
        let needs = self.needs(at, name, (new, whose), has)?;
        if wrong!(ItsThereAndTheOpenAreTwoHolds) {
            let place = (folder, needs.name.clone());
            let is_there = self.all.with(at, |all, _| all.at(&place).is_some());
            if is_there {
                let there = self.all.with(at, |all, _| {
                    let (entry, _) = all.at(&place).ok_or(ChangeEnd::Missing)?;
                    Ok::<_, ChangeEnd>(entry.is.clone())
                });
                return there.map(|is| (Was::There, is));
            }
        }
        // What isn't used goes back after the hold.
        let mut needs = Some(needs);
        self.all.with(at, |all, at| {
            let its = all.folders.get(&folder).ok_or(ChangeEnd::FolderGone)?;
            if wrong!(WhatIsThereNeedsRoomToo) {
                room()?;
            }
            let name = needs.as_ref().map(|needs| &needs.name);
            if let Some(entry) = name.and_then(|name| its.names.get(name)) {
                let names = all.has_names(&entry.is.file);
                self.shows(at, its, Ok((&entry.is, names)), whose, look)?;
                return Ok((Was::There, entry.is.clone()));
            }
            let Shares { file: share, name } = room()?;
            const UNUSED: &str = "nobody has used it";
            let file = &must(needs.as_ref(), UNUSED).file;
            let mut owner = new.owner;
            let will_be = SeenNew {
                file: file.id(self.id),
                entry: if wrong!(ALookHearsTheEntryBefore) {
                    EntryNr(all.next_entry.0.wrapping_sub(1))
                } else {
                    all.next_entry
                },
                owner: &mut owner,
            };
            self.shows(at, its, Err(will_be), whose, look)?;
            let new_one = must(needs.take(), UNUSED);
            new_one.file.changes(at, |kept| {
                kept.share = share;
                if !wrong!(ALookDecidesForNobody) {
                    *kept.owner(whose) = owner
                }
            });
            Ok((
                Was::Made,
                all.adds(at, folder, (new_one, name), new.stamps.folder),
            ))
        })
    }
    /// Makes a file that is in no folder. This is its only user, and it goes with the last one.
    ///
    /// `folder` is only for the look, and may have been removed already. `room` is asked as in [`make`](Names::make).
    pub fn make_nameless<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        folder: &File<S>,
        (new, whose, has): ((Begins, MayGetAName), Whose, Inside<S>),
        room: &dyn Fn() -> Result<Shares<S>, Full>,
        look: &mut Look<'_>,
    ) -> Result<Opened<S>, ChangeEnd> {
        let (begins, later) = new;
        let file = self.new_file(at, (begins, whose), has, None)?;
        self.all.with(at, |_, at| {
            let Shares { file: share, name } = room()?;
            let attr = folder.attr(at, self.id, whose);
            look(
                at,
                Seen {
                    folder: Some(&attr),
                    node: None,
                    new: None,
                },
            )?;
            file.changes(at, |kept| {
                kept.links = 0;
                kept.share = share;
                kept.later = if wrong!(AnyNamelessFileGetsAName) {
                    MayGetAName::Yes
                } else {
                    later
                };
                if !wrong!(ANamelessFileTakesNoPlace) {
                    kept.place = name
                }
            });
            Ok(Opened {
                entry: NO_ENTRY,
                file,
            })
        })
    }
    /// It has a number that no other file of this tree has or will have.
    fn new_file<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        new: (Begins, Whose),
        has: Inside<S>,
        way_up: Option<Ref<WayUp<S>>>,
    ) -> Result<Ref<File<S>>, TakeError> {
        // A number that nobody gets in the end is no loss.
        let nr = self.all.with(at, |all, _| {
            let nr = all.next_file;
            all.next_file = nr.next();
            nr
        });
        Ref::new(at, &self.files.files, File::new(nr, new, has, way_up))
    }
    /// All memory for a new file.
    #[inline(never)]
    fn needs<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        name: N,
        new: (Begins, Whose),
        has: Inside<S>,
    ) -> Result<Needs<N, S>, TakeError> {
        let room = Room {
            name: Vacant::new(at)?,
            list: Vacant::new(at)?,
        };
        let place = Vacant::new(at)?;
        let (folder, way_up) = match new.0.kind {
            Kind::Folder => {
                let none = Portions::new(Above(Locked::new(KeepsOne(None))));
                let way_up = Ref::new(at, &self.files.ways_up, none)?;
                (Some(Vacant::new(at)?), Some(way_up))
            }
            Kind::File | Kind::Link | Kind::Special => (None, None),
        };
        let file = self.new_file(at, new, has, way_up)?;
        Ok(Needs {
            name,
            room,
            place,
            folder,
            file,
        })
    }
    /// Opens what has this name.
    pub fn open<H: Level>(
        &self,
        at: &mut At<'_, H>,
        folder: FileNr,
        name: N::Asked<'_>,
    ) -> Option<Opened<S>> {
        self.all.with(at, |all, _| {
            let folder = all.folders.get(&folder)?;
            let (_, entry) = folder.names.find(|it| it.against(name))?;
            Some(entry.is.clone())
        })
    }
    /// Only a look. It gives back what has the name, or `None` for what is open already.
    pub fn ask<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (what, open): (Aim<'_, N>, &File<S>),
        whose: Whose,
        look: &mut Look<'_>,
    ) -> Result<Option<Opened<S>>, ChangeEnd> {
        self.all.with(at, |all, at| {
            if let Aim::Entry(NO_ENTRY) = what {
                self.shows_alone(all, at, (NO_ENTRY, open), whose, look)?;
                return Ok(None);
            }
            let place = match (&what, all.place(&what)) {
                // It's open, and its name has gone.
                (Aim::Entry(_), Err(ChangeEnd::Missing)) if !wrong!(AskingNeedsAName) => {
                    self.shows_alone(all, at, (NO_ENTRY, open), whose, look)?;
                    return Ok(None);
                }
                (_, place) => place?,
            };
            let (entry, folder) = all.at(&place).ok_or(ChangeEnd::Missing)?;
            let names = all.has_names(&entry.is.file);
            self.shows(at, folder, Ok((&entry.is, names)), whose, look)?;
            Ok(match what {
                Aim::Name(..) => Some(entry.is.clone()),
                Aim::Entry(_) => None,
            })
        })
    }
    /// For what was asked for by itself, and not by a name.
    fn shows_alone(
        &self,
        all: &All<N, S>,
        at: &mut At<'_, TreeL>,
        (entry, file): (EntryNr, &File<S>),
        whose: Whose,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let names = all.has_names(file);
        self.sees(at, (entry, file, names), whose, |at, node| {
            let node = Some(node);
            look(
                at,
                Seen {
                    folder: None,
                    node,
                    new: None,
                },
            )
        })?;
        Ok(())
    }
    /// Changes what is known of a file, also if its last name has gone. The look makes that from what it sees.
    pub fn change<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (entry, file): (EntryNr, &File<S>),
        whose: Whose,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        self.changes(at, (entry, file), whose, look, |_| Ok(()))
    }
    /// The same with something else that changes in that hold, once the look has allowed it. If `also` can't, nothing has changed.
    pub fn changes<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        (entry, file): (EntryNr, &File<S>),
        whose: Whose,
        look: &mut LookAtChange<'_>,
        also: impl FnOnce(&mut At<'_, TreeL>) -> Result<R, ChangeEnd>,
    ) -> Result<R, ChangeEnd> {
        self.all.with(at, |all, at| {
            // Its entry may have gone by now.
            let has_a_name = all.places.get(&entry).is_some() || wrong!(AnOldEntryIsShown);
            let entry = if has_a_name { entry } else { NO_ENTRY };
            let names = all.has_names(file);
            let change = self.sees(at, (entry, file, names), whose, |at, node| {
                let node = Some(node);
                look(
                    at,
                    Seen {
                        folder: None,
                        node,
                        new: None,
                    },
                )
            })?;
            if wrong!(ARefusedChangeSetsTheTime) {
                file.stamps(at, change.times)
            }
            let also = also(at)?;
            file.changes(at, |kept| {
                kept.runnable = change.runnable.unwrap_or(kept.runnable);
                let owner = kept.owner(whose);
                *owner = change.owner.unwrap_or(*owner);
                kept.stamp(change.times)
            });
            Ok(also)
        })
    }
    /// A name goes. A folder has to be empty.
    pub fn remove<H: Level>(
        &self,
        at: &mut At<'_, H>,
        what: Aim<'_, N>,
        (stamps, whose): (Stamps, Whose),
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let stamps = if wrong!(ARemoveSetsNoTimes) {
            Stamps::default()
        } else {
            stamps
        };
        let mut looks = |all: &All<N, S>, at: &mut At<'_, TreeL>| {
            let place = all.place(&what)?;
            let (entry, folder) = all.at(&place).ok_or(ChangeEnd::Missing)?;
            let names = all.has_names(&entry.is.file);
            if names == HasNames::Yes && wrong!(AFullFolderIsNotLookedAt) {
                return Err(ChangeEnd::NotEmpty);
            }
            self.shows(at, folder, Ok((&entry.is, names)), whose, look)?;
            if names == HasNames::Yes {
                return Err(ChangeEnd::NotEmpty);
            }
            Ok(place)
        };
        let before = if wrong!(TheLookComesBeforeTheHold) {
            Some(self.all.with(at, |all, at| looks(all, at))?)
        } else {
            None
        };
        // What has gone ends after the hold.
        let _gone = self.all.with(at, |all, at| {
            let place = match before {
                Some(place) => place,
                None => looks(all, at)?,
            };
            let (room, entry) = all.takes(&place).ok_or(ChangeEnd::Missing)?;
            all.loses(at, place.0, entry.is.file.kind, stamps.folder);
            Ok::<_, ChangeEnd>(all.forgets(at, Some(room), entry, stamps.node))
        })?;
        Ok(())
    }

    /// Bare: about how many bytes one more name takes in the maps. Its own count for themselves.
    pub fn each_name() -> usize {
        size_of::<(N, Entry<S>)>()
            .saturating_add(size_of::<(Mark, N)>())
            .saturating_add(size_of::<(EntryNr, Place<N>)>())
    }
    /// The file gets one more name, if it still has one, or the first one, if it may. `room` is asked as in [`make`](Names::make), and says nothing for a
    /// first name, because the file brings its place along.
    pub fn link<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        what: Another<N, S>,
        room_for_it: &dyn Fn(Gets) -> Result<Option<Share<S>>, Full>,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let room = Room {
            name: Vacant::new(at)?,
            list: Vacant::new(at)?,
        };
        let place = Vacant::new(at)?;
        let may_be = |at: &mut At<'_, TreeL>, file: &File<S>| {
            (file.kept).with(at, |kept, _| match (kept.links, kept.later) {
                (0, MayGetAName::Yes) => Ok(Gets::ItsFirst),
                (0, MayGetAName::No) if !wrong!(WhatHasGoneGetsAName) => Err(ChangeEnd::Missing),
                _ => Ok(Gets::OneMore),
            })
        };
        let early = if wrong!(TheFirstNameIsAskedForInAnotherHold) {
            Some(self.all.with(at, |_, at| may_be(at, &what.file)))
        } else {
            None
        };
        // What isn't used goes back after the hold.
        let mut needs = Some((what, room, place));
        self.all.with(at, |all, at| {
            const UNUSED: &str = "nobody has used it";
            let (what, _, _) = must(needs.as_ref(), UNUSED);
            let (file, whose) = (&what.file, what.whose);
            let to = all.folders.get(&what.folder);
            let to = to.ok_or(ChangeEnd::FolderGone)?;
            if to.names.get(&what.name).is_some() {
                return Err(ChangeEnd::Taken);
            }
            if file.kind == Kind::Folder {
                return Err(ChangeEnd::NotThisKind);
            }
            let gets = match early {
                Some(early) => early,
                None => may_be(at, file),
            }?;
            let its_place = room_for_it(gets)?;
            let attr = to.itself.file.attr(at, self.id, whose);
            let its = (NO_ENTRY, &**file, HasNames::No);
            self.sees(at, its, whose, |at, node| {
                let (from, to, there) = (None, &attr, None);
                look(
                    at,
                    SeenMove {
                        from,
                        to,
                        node,
                        there,
                    },
                )
            })?;
            let (what, room, place) = must(needs.take(), UNUSED);
            let its_place = match gets {
                Gets::ItsFirst => what.file.kept.with(at, |kept, _| {
                    if !wrong!(AFirstNameMayComeAgain) {
                        kept.later = MayGetAName::No
                    }
                    kept.place.take()
                }),
                Gets::OneMore => its_place,
            };
            all.links(at, what, its_place, (room, place));
            Ok(())
        })
    }

    /// The file gets another name, and what has that one goes. In one hold, so nobody finds neither name, or a folder below itself. If it's
    /// its own name already, nothing happens after the look.
    ///
    /// `room` is asked last of all, in the hold, and with the old name.
    pub fn rename<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (what, room): (&Moves<'_, N>, &RoomFor<'_, N>),
        until: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        // Most often it's a file, and needs nobody's turn.
        match self.moves(at, (what, room), Turn::IsNobodys, look) {
            Ok(()) => return Ok(()),
            Err(Stays::Because(why)) => return Err(why),
            Err(Stays::NeedsTheTurn) => {}
        }
        let done = self.moves.with(at, me, until, |(), at| {
            let (from, folder) = self.all.with(at, |all, _| {
                let place = all.place(&what.from)?;
                let (entry, _) = all.at(&place).ok_or(ChangeEnd::Missing)?;
                Ok::<_, ChangeEnd>((place.0, entry.is.file.nr))
            })?;
            if from != what.folder {
                self.climbs(at, me, what.folder, folder)?
            }
            // If the name means something else by now, that's no folder that was there as we climbed: such a one would have needed the turn. A newer
            // one isn't above anything that is older.
            self.moves(at, (what, room), Turn::IsTheirs, look)
                .map_err(|why| match why {
                    Stays::Because(why) => why,
                    Stays::NeedsTheTurn => stop("the turn is theirs"),
                })
        });
        if done.is_err() && wrong!(AKilledOneMovesItsFolder) {
            let moved = self.moves(at, (what, room), Turn::IsTheirs, look);
            return moved.map_err(|_| ChangeEnd::NotThisKind);
        }
        done.map_err(FileEnd::Ended)?
    }
    /// From the target to the top: `what` isn't there. Whoever calls this has the turn. So nobody gets another folder above it meanwhile. One that is
    /// removed says so. A kill ends it between two holds.
    fn climbs<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: FileNr,
        what: FileNr,
    ) -> Result<(), ChangeEnd> {
        let mut here = from;
        loop {
            let left = self.all.with(at, |all, _| {
                for _ in 0..self.few.climbs {
                    if here == what {
                        return Err(ChangeEnd::IntoItself);
                    }
                    let above = all.folders.get(&here).ok_or(ChangeEnd::FolderGone)?.above;
                    if above == here {
                        return Ok(Left::Nothing);
                    }
                    here = above
                }
                Ok(Left::More)
            })?;
            if left == Left::Nothing {
                return Ok(());
            }
            S::pauses_in_a_wait(&mut at.lend());
            if !wrong!(AClimbIsDeaf) {
                (me.word().alive()).map_err(TakeError::Killed)?
            }
        }
    }
    /// The hold in which it happens.
    fn moves<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (what, room): (&Moves<'_, N>, &RoomFor<'_, N>),
        turn: Turn,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), Stays> {
        let mut half = None;
        // What it replaces ends after the hold.
        let _gone = self.all.with(at, |all, at| {
            let from = match self.may_move(all, at, what, turn, look)? {
                Goes::Nowhere => return Ok(None),
                Goes::IntoOtherLetters(place) => {
                    room(&place.1)?;
                    let (entry, folder) = all.at(&place).ok_or(ChangeEnd::Missing)?;
                    if !wrong!(OtherLettersLeaveTheFilesTimes) {
                        entry.is.file.links(at, Links::Same, what.stamps.node);
                    }
                    if !wrong!(OtherLettersLeaveTheFoldersTimes) {
                        (folder.itself.file).links(at, Links::Same, what.stamps.folder);
                    }
                    all.writes_anew(place.0, &what.name);
                    return Ok(None);
                }
                Goes::From(place) => place,
            };
            room(&from.1)?;
            let taken = all.takes(&from).ok_or(ChangeEnd::Missing)?;
            all.loses(at, from.0, taken.1.is.file.kind, what.stamps.folder);
            if wrong!(ARenameIsTwoHolds) {
                half = Some(taken);
                return Ok(None);
            }
            Ok::<_, Stays>(all.comes(at, taken, what))
        })?;
        if let Some(taken) = half {
            let _gone = self.all.with(at, |all, at| all.comes(at, taken, what));
        }
        Ok(())
    }
    /// Says what there is to do.
    fn may_move(
        &self,
        all: &All<N, S>,
        at: &mut At<'_, TreeL>,
        what: &Moves<'_, N>,
        turn: Turn,
        look: &mut LookAtMove<'_>,
    ) -> Result<Goes<N>, Stays> {
        let place = all.place(&what.from)?;
        let (entry, from) = all.at(&place).ok_or(ChangeEnd::Missing)?;
        let stays_inside = place.0 == what.folder;
        let is_free = match turn {
            Turn::IsTheirs => true,
            Turn::IsNobodys if stays_inside && wrong!(ARenameInsideTakesNoTurn) => true,
            Turn::IsNobodys => wrong!(FoldersMoveWithoutATurn),
        };
        let needs_the_turn = entry.is.file.kind == Kind::Folder && !is_free;
        // The personality is asked once, in the hold in which it happens.
        if needs_the_turn && !wrong!(ATurnIsLookedAtToo) {
            return Err(Stays::NeedsTheTurn);
        }
        let to = all.folders.get(&what.folder);
        let to = to.ok_or(ChangeEnd::FolderGone)?;
        let over = to.names.get(&what.name);
        let is_itself = over.is_some_and(|over| over.is.entry == entry.is.entry);
        let gets_letters =
            is_itself && !place.1.is_written_as(&what.name) && !wrong!(OtherLettersAreNothingNew);
        match what.there {
            IfThere::Replace => {}
            // Its own name in other letters is never taken.
            IfThere::Refuse if over.is_some() && !gets_letters => {
                return Err(ChangeEnd::Taken.into());
            }
            IfThere::Refuse => {}
            IfThere::Swap => return Err(ChangeEnd::NotThisKind.into()),
        }
        let over = over.map(|over| (&over.is, all.has_names(&over.is.file)));
        let its = (&entry.is, all.has_names(&entry.is.file));
        self.shows_both(at, (from, to), (its, over), what.whose, look)?;
        if needs_the_turn {
            return Err(Stays::NeedsTheTurn);
        }
        if gets_letters {
            return Ok(Goes::IntoOtherLetters(place));
        }
        if is_itself {
            return Ok(Goes::Nowhere);
        }
        if over.is_some_and(|(_, names)| names == HasNames::Yes) {
            return Err(ChangeEnd::NotEmpty.into());
        }
        Ok(Goes::From(place))
    }
    #[inline(never)]
    #[expect(clippy::type_complexity, reason = "two of each, side by side")]
    fn shows_both(
        &self,
        at: &mut At<'_, TreeL>,
        (from, to): (&Folder<N, S>, &Folder<N, S>),
        ((it, names), over): ((&Opened<S>, HasNames), Option<(&Opened<S>, HasNames)>),
        whose: Whose,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let from = from.itself.file.attr(at, self.id, whose);
        let to = to.itself.file.attr(at, self.id, whose);
        let (from, to) = (Some(&from), &to);
        self.sees(at, (it.entry, &it.file, names), whose, |at, node| {
            let there = match over {
                Some((over, _)) if core::ptr::eq(&raw const *over.file, &raw const *it.file) => {
                    Some(SeenThere::ItIsTheSame(over.entry))
                }
                Some(_) | None => None,
            };
            let another = over.filter(|_| there.is_none());
            let Some((over, names)) = another else {
                return look(
                    at,
                    SeenMove {
                        from,
                        to,
                        node,
                        there,
                    },
                );
            };
            self.sees(at, (over.entry, &over.file, names), whose, |at, there| {
                let there = Some(SeenThere::Another(there));
                look(
                    at,
                    SeenMove {
                        from,
                        to,
                        node,
                        there,
                    },
                )
            })
        })?;
        Ok(())
    }

    /// The next few names behind a mark, and where to go on. `None` at the end. **A name that is there all the time comes exactly once,** whatever comes
    /// and goes meanwhile.
    pub fn list<H: Level>(
        &self,
        at: &mut At<'_, H>,
        folder: FileNr,
        after: Mark,
        each: &mut EachOne<'_, N, S>,
    ) -> Result<Option<Mark>, FileEnd> {
        self.all.with(at, |all, at| {
            let its = all.folders.get(&folder).ok_or(FileEnd::Gone)?;
            let mut last = after;
            for _ in 0..self.few.lists {
                let Some((&mark, name)) = its.list.starting_at(&behind(last)) else {
                    return Ok(None);
                };
                let entry = must(its.names.get(name), "what is listed is there");
                let file = &entry.is.file;
                each(at, Lists { name, file, mark });
                last = mark
            }
            Ok(Some(last))
        })
    }
    /// The mark of the newest name. Those that come later are behind it.
    pub fn last_mark<H: Level>(&self, at: &mut At<'_, H>, folder: FileNr) -> Result<Mark, FileEnd> {
        self.all.with(at, |all, _| {
            let its = all.folders.get(&folder).ok_or(FileEnd::Gone)?;
            if wrong!(AListHasNoEnd) {
                return Ok(Mark::LAST);
            }
            Ok(Mark::at(its.next.get().saturating_sub(1)))
        })
    }
    /// The folder that this one is in, also if that was before it was removed, and if that one has gone too. The root's is the root.
    pub fn parent<H: Level>(&self, at: &mut At<'_, H>, of: &File<S>) -> Option<Opened<S>> {
        self.all.with(at, |all, at| match all.folders.get(&of.nr) {
            Some(folder) => Some(all.folders.get(&folder.above)?.itself.clone()),
            None => of
                .kept
                .with(at, |kept, _| kept.was_in.clone())
                .filter(|above| {
                    all.folders.get(&above.file.nr).is_some() || !wrong!(TheWayUpEndsAtTheNextGap)
                }),
        })
    }
    /// The same with the name that it has there. `None` if it has none.
    pub fn called<H: Level>(&self, at: &mut At<'_, H>, of: EntryNr) -> Option<(Opened<S>, N)> {
        self.all.with(at, |all, _| {
            let (folder, name) = all.places.get(&of)?;
            Some((all.folders.get(folder)?.itself.clone(), name.clone()))
        })
    }

    /// The next part of its end. Its last mount and its last node have gone, so nobody else is here.
    ///
    /// Bare: how many folders have gone in this part.
    pub fn ends_a_little<H: Level>(&self, at: &mut At<'_, H>) -> (Left, usize) {
        let mut folders = 0_usize;
        for _ in 0..self.few.ends {
            let (_gone, _folder, left) = self.all.with(at, |all, _| {
                let Some((&nr, folder)) = all.folders.first() else {
                    return (None, None, Left::Nothing);
                };
                if let Some(name) = folder.names.first().map(|(name, _)| name.clone()) {
                    let taken = all.takes(&(nr, name));
                    let (room, entry) = must(taken, "it was there");
                    let gone = Gone {
                        _room: Some(room),
                        _place: all.places.take(&entry.is.entry),
                        _folder: None,
                        _entry: entry,
                    };
                    return (Some(gone), None, Left::More);
                }
                let mut folder = all.folders.remove(&nr);
                folders = folders.saturating_add(1);
                // The next one goes inside of this one's end, with all that it has.
                while wrong!(AFolderEndsInsideAnother)
                    && let Some(next) = all.folders.first().map(|(nr, _)| *nr)
                {
                    folder = all.folders.remove(&next);
                    folders = folders.saturating_add(1)
                }
                (None, folder, Left::More)
            });
            if left == Left::Nothing {
                return (Left::Nothing, folders);
            }
        }
        (Left::More, folders)
    }
}
impl<N: Called, S: Sys> Ends<S> for Names<N, S> {
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        self.ends_a_little(at).0 == Left::More
    }
}
impl<N: Called, S: Sys> All<N, S> {
    /// Something new. Its memory is there, and the name is free. `stamp` is for its folder.
    fn adds(
        &mut self,
        at: &mut At<'_, TreeL>,
        folder: FileNr,
        (new, its_place): (Needs<N, S>, Option<Share<S>>),
        stamp: NewTimes,
    ) -> Opened<S> {
        let entry = self.next_entry;
        self.next_entry = EntryNr(entry.0.wrapping_add(1));
        let Needs {
            name,
            room,
            place,
            folder: its_folder,
            file,
        } = new;
        let is = Opened { entry, file };
        self.places.insert(place, entry, (folder, name.clone()));
        if let Some(room) = its_folder {
            let its = Folder::new(folder, is.clone());
            self.folders.insert(room, is.file.nr, its);
        }
        self.gets(at, folder, is.file.kind, stamp);
        // Its mark comes as it goes in.
        let (mark, is_new) = (Mark::FIRST, is.clone());
        let first = Entry {
            mark,
            is: is_new,
            place: its_place,
        };
        let none = self.puts(room, (folder, name), first);
        drop(none);
        is
    }
    /// A file that has a name gets one more.
    fn links(
        &mut self,
        at: &mut At<'_, TreeL>,
        what: Another<N, S>,
        its_place: Option<Share<S>>,
        (room, place): (Room<N, S>, Vacant<EntryNr, Place<N>, S>),
    ) {
        let Another {
            file,
            folder,
            name,
            stamps,
            whose: _,
        } = what;
        let entry = self.next_entry;
        self.next_entry = EntryNr(entry.0.wrapping_add(1));
        self.places.insert(place, entry, (folder, name.clone()));
        let more = if wrong!(ASecondNameIsNoLink) {
            Links::Same
        } else {
            Links::OneMore
        };
        file.links(at, more, stamps.node);
        self.gets(at, folder, file.kind, stamps.folder);
        let another = Entry {
            // Its mark comes as it goes in.
            mark: Mark::FIRST,
            is: Opened { entry, file },
            place: its_place,
        };
        let none = self.puts(room, (folder, name), another);
        drop(none)
    }
    /// What has been taken out comes in under its new name. What had that goes.
    fn comes(
        &mut self,
        at: &mut At<'_, TreeL>,
        (room, entry): (Room<N, S>, Entry<S>),
        what: &Moves<'_, N>,
    ) -> Option<Gone<N, S>> {
        let Stamps { folder, node } = if wrong!(ARenameSetsNoTimes) {
            Stamps::default()
        } else {
            what.stamps
        };
        let file = &entry.is.file;
        file.links(at, Links::Same, node);
        self.gets(at, what.folder, file.kind, folder);
        let (room, old) = self.puts(room, (what.folder, what.name.clone()), entry)?;
        self.loses(at, what.folder, old.is.file.kind, folder);
        Some(self.forgets(at, room, old, node))
    }
    /// A folder gets something of this kind.
    fn gets(&self, at: &mut At<'_, TreeL>, folder: FileNr, kind: Kind, stamp: NewTimes) {
        if let Some(folder) = self.folders.get(&folder) {
            let links = Links::OneMore.of(kind);
            folder.itself.file.links(at, links, stamp)
        }
    }
    /// Or loses it.
    fn loses(&self, at: &mut At<'_, TreeL>, folder: FileNr, kind: Kind, stamp: NewTimes) {
        if let Some(folder) = self.folders.get(&folder) {
            let links = Links::OneLess.of(kind);
            folder.itself.file.links(at, links, stamp)
        }
    }
}

/// For the model, while nobody else is here.
#[cfg(test)]
impl<N: Called, S: Sys> Names<N, S> {
    /// Is all as it should be, and how many entries can be reached from the top?
    ///
    /// Bare: a count of entries.
    pub fn check<H: Level>(&self, at: &mut At<'_, H>) -> Result<usize, &'static str> {
        self.all.with(at, |all, at| {
            let mut here = Some(FileNr::ROOT);
            let [mut entries, mut folders, mut named] = [0_usize; 3];
            // A folder without a name has a wrong count too, and that says less.
            let mut counts = Ok(());
            while let Some(nr) = here {
                let folder = all.folders.get(&nr).ok_or("a folder is nowhere")?;
                folders = folders.saturating_add(1);
                let mut mark = behind(Mark::FIRST);
                let mut links = 2_u32;
                while let Some((next, name)) = folder.list.starting_at(&mark) {
                    let entry = folder.names.get(name).ok_or("a listed name isn't there")?;
                    if entry.mark != *next {
                        return Err("a name is listed twice");
                    }
                    let place = all.places.get(&entry.is.entry);
                    if place.is_none_or(|(at, its)| (*at, its) != (nr, name)) {
                        return Err("an entry is somewhere else than it says");
                    }
                    let its = all.folders.get(&entry.is.file.nr);
                    if (entry.is.file.kind == Kind::Folder) != its.is_some() {
                        return Err("a folder that has a name isn't there");
                    }
                    if its.is_some_and(|its| its.above != nr) {
                        return Err("a folder is wrong about the one above it");
                    }
                    if its.is_some_and(|its| its.itself.entry != entry.is.entry) {
                        return Err("a folder is wrong about its entry");
                    }
                    entries = entries.saturating_add(1);
                    named = named.saturating_add(usize::from(its.is_some()));
                    links = links.saturating_add(u32::from(its.is_some()));
                    mark = behind(*next)
                }
                if folder.itself.file.kept.with(at, |kept, _| kept.links) != links {
                    counts = Err("a folder is wrong about how many are in it")
                }
                here = (all.folders.starting_at(&nr.next())).map(|(nr, _)| *nr)
            }
            if named.saturating_add(1) != folders {
                return Err("a folder is there, and has no name");
            }
            counts?;
            // Each goes up to the top, in no more steps than there are folders.
            let mut next = FileNr::ROOT;
            while let Some((&nr, _)) = all.folders.starting_at(&next) {
                let (mut climbs, mut steps) = (nr, 0_usize);
                while climbs != FileNr::ROOT {
                    climbs = all.folders.get(&climbs).ok_or("the way up ends")?.above;
                    steps = steps.saturating_add(1);
                    if steps > folders {
                        return Err("a folder is below itself");
                    }
                }
                next = nr.next()
            }
            Ok(entries)
        })
    }
}
