//! The names of a tree in memory: a sketch that comes before the code (plan of slice 6 on #5439, section 2). It has the lock, the maps and the order of
//! each step as they are planned, on `carrick-mem`'s own maps and `carrick-sync`'s own locks. The rest of a file isn't here: no times, no bytes.
//!
//! **One lock has all names of a tree,** and each change is one hold of it. So nobody ever sees half of one.
//!
//! **A rename needs no memory.** What it takes out of one folder brings the room for the other one.
//!
//! **Whoever renames a folder has the turn "a folder moves",** also inside of one folder. Only then does the name still mean what it meant when
//! they climbed from the target to the top. Two renames inside of one folder could give the name to a folder above the target meanwhile.
//!
//! **A folder that is removed leaves [`All::folders`] in the same hold.** So nobody puts a name into it, and a number never comes again.
//!
//! What the code needs and this doesn't show: a look-up with a name that isn't in a map's own form. Here a name is a small value.
use carrick_mem::{Map, Pool, Pooled, Ref, Sys, TakeError, Vacant};
use carrick_sync::{
    At, Current, Drain, Ended, Law, Level, Locked, MayAllocate, MayWaitForever, Mutex, NameL,
    ObjectL, Until, WatchL,
};
use std::fmt::Debug;

/// The plan has a level of its own just before this one. A look may take what comes after it.
pub type TreeL = WatchL;

/// A file or a folder. No number comes twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileNr(u64);
/// One name of one file. A rename keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntryNr(u64);
/// Where a name stands in the list of its folder. It only grows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark(u64);
impl Mark {
    pub const START: Mark = Mark(0);
}
/// A name, with its hash first.
pub trait Called: Ord + Copy + Debug + Send + Sync + 'static {}
impl<N: Ord + Copy + Debug + Send + Sync + 'static> Called for N {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Folder,
}
/// The file itself. It lives as long as a name or an open node of it.
pub struct File<S: Sys> {
    pub nr: FileNr,
    pub kind: Kind,
    /// Something of a personality's: how many have it open.
    pub open: Locked<Open, ObjectL, S>,
}
#[derive(Default)]
pub struct Open(pub u32);
impl Law for Open {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for File<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// What somebody has opened, and by which of its names.
pub struct Node<S: Sys> {
    pub file: Ref<File<S>>,
    pub entry: EntryNr,
}
/// A name in a folder.
pub type Place<N> = (FileNr, N);

struct Entry<S: Sys> {
    nr: EntryNr,
    mark: Mark,
    file: Ref<File<S>>,
}
struct Folder<N: Called, S: Sys> {
    /// Only its number: a folder never keeps the one above it.
    above: FileNr,
    names: Map<N, Entry<S>, S>,
    list: Map<Mark, N, S>,
    next: Mark,
}
impl<N: Called, S: Sys> Folder<N, S> {
    fn new(above: FileNr) -> Self {
        Folder {
            above,
            names: Map::new(),
            list: Map::new(),
            next: Mark(1),
        }
    }
    fn has_names(&self) -> bool {
        self.names.first().is_some()
    }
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
    _file: Ref<File<S>>,
    _room: Option<Room<N, S>>,
    _place: Option<ItsPlace<N, S>>,
    _folder: Option<Folder<N, S>>,
}

/// What a personality sees in the hold that opens or changes a name.
pub struct Seen<'a, S: Sys> {
    pub file: &'a File<S>,
    /// It's a folder, and isn't empty.
    pub has_names: bool,
}
/// A rename's look: what moves, and what has the new name.
type LookAtBoth<'l, S> =
    dyn FnMut(&mut At<'_, TreeL>, Seen<'_, S>, Option<Seen<'_, S>>) -> Result<(), Refused> + 'l;
/// The personality's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    NotThere,
    /// Somebody has removed the folder.
    FolderHasGone,
    HasNames,
    /// A folder would be below itself.
    IntoItself,
    Refused,
    MemoryIsFull,
    Ended,
}
impl From<TakeError> for No {
    fn from(_: TakeError) -> No {
        No::MemoryIsFull
    }
}
impl From<Ended> for No {
    fn from(_: Ended) -> No {
        No::Ended
    }
}
impl From<Refused> for No {
    fn from(_: Refused) -> No {
        No::Refused
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Was {
    Made,
    There,
}
/// Is there more to do?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum More {
    Yes,
    No,
}
/// Whoever renames has the turn, or not.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    IsTheirs,
    IsNobodys,
}
/// It's a folder, so whoever moves it needs the turn.
struct NeedsTheTurn;

pub struct Names<N: Called, S: Sys> {
    all: Locked<All<N, S>, TreeL, S>,
    /// "A folder moves."
    moves: Mutex<(), NameL, S>,
    files: &'static Pool<File<S>>,
    few: Few,
}
/// What one hold goes over.
#[derive(Clone, Copy)]
pub struct Few {
    /// So many folders on the way to the top.
    pub climbs: usize,
    /// So many names of a list.
    pub lists: usize,
    /// So many records, as a tree ends.
    pub ends: usize,
}
impl<N: Called, S: Sys> All<N, S> {
    fn at(&self, (folder, name): Place<N>) -> Result<&Entry<S>, No> {
        let folder = self.folders.get(&folder).ok_or(No::FolderHasGone)?;
        folder.names.get(&name).ok_or(No::NotThere)
    }
    fn sees<'a>(&self, entry: &'a Entry<S>) -> Seen<'a, S> {
        let its = self.folders.get(&entry.file.nr);
        Seen {
            file: &entry.file,
            has_names: its.is_some_and(Folder::has_names),
        }
    }
    /// Takes a name out, and nothing else of the entry.
    fn takes(&mut self, (folder, name): Place<N>) -> Option<(Room<N, S>, Entry<S>)> {
        let folder = self.folders.get_mut(&folder)?;
        let (its_name, entry) = folder.names.take(&name)?;
        let (list, _) = folder.list.take(&entry.mark).expect("each name is listed");
        let name = its_name;
        Some((Room { name, list }, entry))
    }
    /// An entry goes for good.
    fn forgets(&mut self, room: Option<Room<N, S>>, entry: Entry<S>) -> Gone<N, S> {
        let nr = entry.file.nr;
        let folder = if wrong!(ARemovedFolderTakesAName) {
            None
        } else {
            self.folders.remove(&nr)
        };
        Gone {
            _room: room,
            _place: self.places.take(&entry.nr),
            _folder: folder,
            _file: entry.file,
        }
    }
    /// Puts an entry into a folder that is there. If the name is taken, what has it goes, and the name keeps its place in the list. So whoever goes
    /// through that finds the name once, whatever it means by then.
    fn puts(&mut self, room: Room<N, S>, to: Place<N>, mut entry: Entry<S>) -> Option<Gone<N, S>> {
        let (folder, name) = to;
        let (nr, file, kind) = (entry.nr, entry.file.nr, entry.file.kind);
        let its = self
            .folders
            .get_mut(&folder)
            .expect("whoever puts has looked");
        let replaced = if let Some(old) = its.names.get_mut(&name)
            && !wrong!(AReplacedNameIsListedAnew)
        {
            entry.mark = old.mark;
            Some((Some(room), std::mem::replace(old, entry)))
        } else {
            entry.mark = its.next;
            its.next = Mark(its.next.0 + 1);
            its.list.insert(room.list, entry.mark, name);
            let old = its.names.insert(room.name, name, entry);
            // Only with the mistake is there an old one here.
            old.map(|old| {
                its.list.remove(&old.mark);
                (None, old)
            })
        };
        if let Some(place) = self.places.get_mut(&nr)
            && !wrong!(ARenameForgetsWhereItHasPutIt)
        {
            *place = to
        }
        if kind == Kind::Folder
            && let Some(its) = self.folders.get_mut(&file)
        {
            its.above = folder
        }
        replaced.map(|(room, old)| self.forgets(room, old))
    }
}
impl<N: Called, S: Sys> Names<N, S> {
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        files: &'static Pool<File<S>>,
        few: Few,
    ) -> Result<(Self, FileNr), TakeError> {
        let root = FileNr(1);
        let mut folders = Map::new();
        folders.insert(Vacant::new(at)?, root, Folder::new(root));
        let all = All {
            folders,
            places: Map::new(),
            next_file: FileNr(2),
            next_entry: EntryNr(1),
        };
        let names = Names {
            all: Locked::new(all),
            moves: Mutex::new(()),
            files,
            few,
        };
        Ok((names, root))
    }
    /// Opens what has the name, or makes something that has it. One hold decides, so nobody ever hears "it's there" and then "it isn't".
    ///
    /// `look` sees what has the name, or nothing.
    pub fn make<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        place: Place<N>,
        kind: Kind,
        look: impl FnOnce(&mut At<'_, TreeL>, Option<Seen<'_, S>>) -> Result<(), Refused>,
    ) -> Result<(Was, Node<S>), No> {
        // All memory comes first.
        let name = Vacant::new(at)?;
        let list = Vacant::new(at)?;
        let its_place = Vacant::new(at)?;
        let its_folder = match kind {
            Kind::Folder => Some(Vacant::new(at)?),
            Kind::File => None,
        };
        let nr = self.all.with(at, |all, _| {
            let nr = all.next_file;
            all.next_file = FileNr(nr.0 + 1);
            nr
        });
        let new = File {
            nr,
            kind,
            open: Locked::new(Open(0)),
        };
        let new = Ref::new(at, self.files, new)?;
        if wrong!(ItsThereAndTheOpenAreTwoHolds)
            && self.all.with(at, |all, _| all.at(place).is_ok())
        {
            let opened = self.open(at, place, |at, seen| look(at, Some(seen)));
            return opened.map(|node| (Was::There, node));
        }
        let (folder, name_of_it) = place;
        // What isn't used goes back after the hold.
        let mut unused = Some((Room { name, list }, its_place, its_folder, new));
        self.all.with(at, |all, at| {
            if all.folders.get(&folder).is_none() {
                return Err(No::FolderHasGone);
            }
            if let Ok(entry) = all.at(place) {
                look(at, Some(all.sees(entry)))?;
                let (file, entry) = (entry.file.clone(), entry.nr);
                return Ok((Was::There, Node { file, entry }));
            }
            look(at, None)?;
            let (room, its_place, its_folder, file) = unused.take().expect("it's here");
            let entry = all.next_entry;
            all.next_entry = EntryNr(entry.0 + 1);
            all.places.insert(its_place, entry, place);
            if let Some(its_folder) = its_folder {
                all.folders.insert(its_folder, nr, Folder::new(folder));
            }
            let its = all.folders.get_mut(&folder).expect("it was there");
            let mark = its.next;
            its.next = Mark(mark.0 + 1);
            its.list.insert(room.list, mark, name_of_it);
            let nr = entry;
            let new = Entry {
                nr,
                mark,
                file: file.clone(),
            };
            its.names.insert(room.name, name_of_it, new);
            Ok((Was::Made, Node { file, entry }))
        })
    }
    pub fn open<H: Level>(
        &self,
        at: &mut At<'_, H>,
        place: Place<N>,
        look: impl FnOnce(&mut At<'_, TreeL>, Seen<'_, S>) -> Result<(), Refused>,
    ) -> Result<Node<S>, No> {
        self.all.with(at, |all, at| {
            let entry = all.at(place)?;
            look(at, all.sees(entry))?;
            let (file, entry) = (entry.file.clone(), entry.nr);
            Ok(Node { file, entry })
        })
    }
    pub fn remove<H: Level>(
        &self,
        at: &mut At<'_, H>,
        place: Place<N>,
        look: impl FnOnce(&mut At<'_, TreeL>, Seen<'_, S>) -> Result<(), Refused>,
    ) -> Result<(), No> {
        self.removes(at, |_| Ok(place), look)
    }
    /// The name by which somebody has opened it goes, wherever a rename has put that. Another name of the file stays.
    pub fn remove_node<H: Level>(
        &self,
        at: &mut At<'_, H>,
        node: &Node<S>,
        look: impl FnOnce(&mut At<'_, TreeL>, Seen<'_, S>) -> Result<(), Refused>,
    ) -> Result<(), No> {
        let place = |all: &All<N, S>| all.places.get(&node.entry).copied().ok_or(No::NotThere);
        self.removes(at, place, look)
    }
    fn removes<H: Level>(
        &self,
        at: &mut At<'_, H>,
        place: impl Fn(&All<N, S>) -> Result<Place<N>, No>,
        look: impl FnOnce(&mut At<'_, TreeL>, Seen<'_, S>) -> Result<(), Refused>,
    ) -> Result<(), No> {
        let mut look = Some(look);
        let mut looks = |all: &All<N, S>, at: &mut At<'_, TreeL>| {
            let seen = all.sees(all.at(place(all)?)?);
            if seen.has_names {
                return Err(No::HasNames);
            }
            look.take().map_or(Ok(()), |look| look(at, seen))?;
            Ok(())
        };
        if wrong!(TheLookComesBeforeTheHold) {
            self.all.with(at, |all, at| looks(all, at))?
        }
        let _gone = self.all.with(at, |all, at| {
            looks(all, at)?;
            let (room, entry) = all.takes(place(all)?).expect("it was there");
            Ok::<_, No>(all.forgets(Some(room), entry))
        })?;
        Ok(())
    }
    /// The file gets another name, and what has that one goes. In one hold, so nobody finds neither name, or a folder below itself.
    ///
    /// `look` sees what moves, and what has the new name.
    pub fn rename<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (from, to): (Place<N>, Place<N>),
        look: impl FnOnce(&mut At<'_, TreeL>, Seen<'_, S>, Option<Seen<'_, S>>) -> Result<(), Refused>,
    ) -> Result<(), No> {
        let mut look = Some(look);
        let mut looks = |at: &mut At<'_, TreeL>, what: Seen<'_, S>, over: Option<Seen<'_, S>>| {
            look.take().map_or(Ok(()), |look| look(at, what, over))
        };
        // Most often it's a file, and needs nobody's turn.
        if let Ok(done) = self.moves(at, (from, to), Turn::IsNobodys, &mut looks) {
            return done;
        }
        self.moves.with(at, me, Until::default(), |(), at| {
            let what = self
                .all
                .with(at, |all, _| all.at(from).map(|entry| entry.file.nr))?;
            if from.0 != to.0 {
                self.climbs(at, to.0, what)?
            }
            // If the name means something else by now, that's no folder that was there as we climbed: such a one would have needed the turn. A newer
            // one isn't above anything that is older.
            let done = self.moves(at, (from, to), Turn::IsTheirs, &mut looks);
            done.unwrap_or_else(|NeedsTheTurn| unreachable!("it's theirs"))
        })?
    }
    /// From the target to the top: `what` isn't there. Whoever calls this has the turn. So nobody gets another folder above it meanwhile. One that is
    /// removed says so.
    fn climbs<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        from: FileNr,
        what: FileNr,
    ) -> Result<(), No> {
        let mut here = from;
        loop {
            let more = self.all.with(at, |all, _| {
                for _ in 0..self.few.climbs {
                    if here == what {
                        return Err(No::IntoItself);
                    }
                    let above = all.folders.get(&here).ok_or(No::FolderHasGone)?.above;
                    if above == here {
                        return Ok(More::No);
                    }
                    here = above
                }
                Ok(More::Yes)
            })?;
            if more == More::No {
                return Ok(());
            }
            S::pauses_in_a_wait(&mut at.lend())
        }
    }
    /// The hold in which it happens.
    fn moves<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (from, to): (Place<N>, Place<N>),
        turn: Turn,
        looks: &mut LookAtBoth<'_, S>,
    ) -> Result<Result<(), No>, NeedsTheTurn> {
        let mut half = None;
        let done = self.all.with(at, |all, at| {
            let what = match all.at(from) {
                Ok(what) => what,
                Err(why) => return Ok(Err(why)),
            };
            let is_free = turn == Turn::IsTheirs
                || wrong!(FoldersMoveWithoutATurn)
                || from.0 == to.0 && wrong!(ARenameInsideTakesNoTurn);
            if what.file.kind == Kind::Folder && !is_free {
                return Err(NeedsTheTurn);
            }
            let over = match all.at(to) {
                Ok(over) if over.nr == what.nr => return Ok(Ok(None)),
                Ok(over) => Some(all.sees(over)),
                Err(No::NotThere) => None,
                Err(why) => return Ok(Err(why)),
            };
            if over.as_ref().is_some_and(|over| over.has_names) {
                return Ok(Err(No::HasNames));
            }
            if let Err(Refused) = looks(at, all.sees(what), over) {
                return Ok(Err(No::Refused));
            }
            let (room, entry) = all.takes(from).expect("it was there");
            if wrong!(ARenameIsTwoHolds) {
                half = Some((room, entry));
                return Ok(Ok(None));
            }
            Ok(Ok(all.puts(room, to, entry)))
        })?;
        if let Some((room, entry)) = half {
            let _gone = self.all.with(at, |all, _| all.puts(room, to, entry));
        }
        // What it has replaced goes here, after the hold.
        Ok(done.map(drop))
    }
    /// The next few names behind a mark, and where to go on. `None` at the end. **A name that is there all the time comes exactly once,** whatever comes
    /// and goes meanwhile.
    pub fn list<H: Level>(
        &self,
        at: &mut At<'_, H>,
        folder: FileNr,
        behind: Mark,
        each: &mut dyn FnMut(N, FileNr),
    ) -> Result<Option<Mark>, No> {
        self.all.with(at, |all, _| {
            let its = all.folders.get(&folder).ok_or(No::FolderHasGone)?;
            let mut last = behind;
            for _ in 0..self.few.lists {
                let Some((mark, name)) = its.list.starting_at(&Mark(last.0 + 1)) else {
                    return Ok(None);
                };
                let entry = its.names.get(name).expect("what is listed is there");
                each(*name, entry.file.nr);
                last = *mark
            }
            Ok(Some(last))
        })
    }
    /// The next part of its end. Its last mount and its last node have gone, so nobody else is here. The code does each part as an errand of its own, as
    /// a set that is watched ends (`ends_in_parts` in the kernel's `lookout.rs`).
    ///
    /// It also says how many folders have gone in this part.
    pub fn ends_a_little<H: Level>(&self, at: &mut At<'_, H>) -> (More, usize) {
        let mut folders = 0;
        for _ in 0..self.few.ends {
            let (_gone, _folder, more) = self.all.with(at, |all, _| {
                let Some((&nr, folder)) = all.folders.first() else {
                    return (None, None, More::No);
                };
                if let Some(name) = folder.names.first().map(|(name, _)| *name) {
                    let (room, entry) = all.takes((nr, name)).expect("it was there");
                    let gone = Gone {
                        _file: entry.file,
                        _room: Some(room),
                        _place: all.places.take(&entry.nr),
                        _folder: None,
                    };
                    return (Some(gone), None, More::Yes);
                }
                let mut folder = all.folders.remove(&nr);
                folders += 1;
                // The next one goes inside of this one's end, with all that it has.
                while wrong!(AFolderEndsInsideAnother)
                    && let Some(next) = all.folders.first().map(|(nr, _)| *nr)
                {
                    folder = all.folders.remove(&next);
                    folders += 1
                }
                (None, folder, More::Yes)
            });
            if more == More::No {
                return (More::No, folders);
            }
        }
        (More::Yes, folders)
    }
    /// Is all as it should be, and how many entries can be reached from the top? For a test, while nobody else is here.
    pub fn check<H: Level>(&self, at: &mut At<'_, H>, root: FileNr) -> Result<usize, &'static str> {
        self.all.with(at, |all, _| {
            let mut here = Some(root);
            let (mut entries, mut folders, mut named) = (0, 0, 0);
            while let Some(nr) = here {
                let folder = all.folders.get(&nr).ok_or("a folder is nowhere")?;
                folders += 1;
                let mut mark = Mark(1);
                while let Some((next, name)) = folder.list.starting_at(&mark) {
                    let entry = folder.names.get(name).ok_or("a listed name isn't there")?;
                    if entry.mark != *next {
                        return Err("a name is listed twice");
                    }
                    if all.places.get(&entry.nr) != Some(&(nr, *name)) {
                        return Err("an entry is somewhere else than it says");
                    }
                    let its = all.folders.get(&entry.file.nr);
                    if (entry.file.kind == Kind::Folder) != its.is_some() {
                        return Err("a folder that has a name isn't there");
                    }
                    if its.is_some_and(|its| its.above != nr) {
                        return Err("a folder is wrong about the one above it");
                    }
                    entries += 1;
                    named += usize::from(its.is_some());
                    mark = Mark(next.0 + 1)
                }
                let next = FileNr(nr.0 + 1);
                here = all.folders.starting_at(&next).map(|(nr, _)| *nr)
            }
            if named + 1 != folders {
                return Err("a folder is there, and has no name");
            }
            // Each goes up to the top, in no more steps than there are folders.
            let mut next = root;
            while let Some((&nr, _)) = all.folders.starting_at(&next) {
                let (mut climbs, mut steps) = (nr, 0);
                while climbs != root {
                    climbs = all.folders.get(&climbs).ok_or("the way up ends")?.above;
                    steps += 1;
                    if steps > folders {
                        return Err("a folder is below itself");
                    }
                }
                next = FileNr(nr.0 + 1)
            }
            Ok(entries)
        })
    }
}
