//! A container's root: a tree in memory over an image. A sketch that comes before the code (plan of 6.6 on #5819). It has the lock, the maps and the
//! order of each step as they are planned, on `carrick-mem`'s own maps and `carrick-sync`'s own locks.
//!
//! **Files go by number:** the one that the image gives them, or a new one above all of those. No number comes twice. So whoever looks something up gets
//! only that, and it takes no memory.
//!
//! **Whoever keeps a file counts under the tree's lock.** They have a small object of their own ([`Keeper`]). To get it says "one more", and its end at a
//! drain point says "one less". The last user of a file that nobody has changed takes its record out in that very hold. So the last user and the next one
//! are two holds of one lock, and nothing is ever half gone.
//!
//! **Memory and all questions to the image come before a hold.** What a hold takes out goes after it: [`Trash`].
//!
//! **Folders have users as files do.** One that is removed keeps its record until its last user goes, and that says what was above it.
//!
//! **A list has two halves:** first the names that the image has in this folder, and then the others. It ends at the [last mark](Layer::last_mark) that the
//! folder had as the list began.
//!
//! What this leaves out: a file has one name, a file never gets the name of a folder or the other way round, rights are only a yes or a no
//! ([`Use::Refused`]), and memory never runs out. A file's bytes are one number
//! here, and a write is one hold: `a_first_write.rs` has the copy. The end of a tree in parts is in `trees.rs`.
use super::wrong;
use carrick_mem::{Map, Pool, Pooled, Ref, Sys, TakeError, Vacant};
use carrick_sync::{
    At, Current, Drain, Ended, Law, Level, Locked, MayAllocate, MayWaitForever, Mutex, NameL,
    ObjectL, PagesL, Until,
};
use std::{any::Any, fmt::Debug, sync::OnceLock};

/// The plan has a level of its own just before this one, and it's a lock apart as this one is. Nothing here takes an object's lock behind it.
pub type TreeL = ObjectL;

/// A file or a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileNr(pub u64);
/// Where a name stands in the list of its folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark(u64);
impl Mark {
    pub const START: Mark = Mark(0);
    /// The image's names have marks below this, and the layer's own have them behind it.
    const SECOND_HALF: Mark = Mark(1 << 62);
    fn next(self) -> Mark {
        Mark(self.0 + 1)
    }
}
pub trait Called: Ord + Copy + Debug + Send + Sync + 'static {}
impl<N: Ord + Copy + Debug + Send + Sync + 'static> Called for N {}
/// A name in a folder.
pub type Place<N> = (FileNr, N);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Folder,
}

/// The image. It never changes and never waits, so whoever asks it may hold anything, and its answers stay right.
#[derive(Clone, Copy)]
pub struct Image<N: 'static>(pub &'static [(FileNr, N, FileNr, Kind)]);
impl<N: Called> Image<N> {
    pub const ROOT: FileNr = FileNr(1);
    /// The layer's own numbers begin here.
    const ITS_NUMBERS_END: FileNr = FileNr(100);
    fn has(&self, nr: FileNr) -> bool {
        nr < Self::ITS_NUMBERS_END
    }
    fn find(&self, (folder, name): Place<N>) -> Option<(FileNr, Kind)> {
        let mut all = self.0.iter();
        let it = all.find(|it| (it.0, it.1) == (folder, name));
        it.map(|it| (it.2, it.3))
    }
    /// `None` for the root.
    fn above(&self, folder: FileNr) -> Option<FileNr> {
        self.0.iter().find(|it| it.2 == folder).map(|it| it.0)
    }
    /// The first name of a folder behind a mark, and its own mark.
    fn behind(&self, folder: FileNr, mark: Mark) -> Option<(Mark, N, FileNr)> {
        let all = (1..).map(Mark).zip(self.0);
        let mut its = all.filter(|(at, it)| *at > mark && it.0 == folder);
        its.next().map(|(at, it)| (at, it.1, it.2))
    }
    fn names(&self, folder: FileNr) -> usize {
        self.0.iter().filter(|it| it.0 == folder).count()
    }
}

/// What the layer has of one file beside its names.
pub struct Record<S: Sys> {
    /// 0 is what the image has.
    bytes: Locked<Bytes, PagesL, S>,
}
struct Bytes(u32);
impl Law for Bytes {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Record<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Record<S> {
    pub fn reads<H: Level>(&self, at: &mut At<'_, H>) -> u32 {
        self.bytes.with(at, |bytes, _| bytes.0)
    }
}
/// What somebody does with a file for as long as they keep it. A personality's note on the file says how many do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    Reads,
    Writes,
    Runs,
    /// Nothing: the look says that they may not.
    Refused,
}
#[derive(Default)]
struct Note {
    write: u32,
    run: u32,
}
impl Note {
    /// A file that runs can't be written, nor the other way round.
    fn lets(&self, what: Use) -> Result<(), No> {
        let is_free = match what {
            Use::Reads => true,
            Use::Writes => self.run == 0,
            Use::Runs => self.write == 0,
            Use::Refused => false,
        };
        if is_free { Ok(()) } else { Err(No::Refused) }
    }
    fn begins(&mut self, what: Use) {
        match what {
            Use::Reads | Use::Refused => {}
            Use::Writes => self.write += 1,
            Use::Runs => self.run += 1,
        }
    }
    fn ends(&mut self, what: Use) {
        match what {
            Use::Reads | Use::Refused => {}
            Use::Writes if wrong!(AWritersNoteStays) => {}
            Use::Writes => self.write -= 1,
            Use::Runs => self.run -= 1,
        }
    }
}
struct Known<S: Sys> {
    record: Ref<Record<S>>,
    users: u32,
    /// Otherwise it goes with its last user, and the file is as in the image again.
    changed: bool,
    /// Without one it goes with its last user.
    has_a_name: bool,
    /// For a folder without one: where it was.
    was_in: Option<FileNr>,
    note: Note,
}
/// A file that the layer says nothing of is as in the image.
enum State<S: Sys> {
    Has(Known<S>),
    /// It was the image's. Whoever has looked it up before finds nothing.
    Gone,
}
/// Where a name is in the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InTheList {
    /// Where the image has it.
    AsInTheImage,
    Behind(Mark),
}
enum Entry {
    Is(FileNr, Kind, InTheList),
    /// The image has this name here.
    Gone,
}
struct Folder<N: Called, S: Sys> {
    /// `None` for the image's, as long as it's where the image has it.
    above: Option<FileNr>,
    names: Map<N, Entry, S>,
    list: Map<Mark, N, S>,
    next: Mark,
    /// So many entries have a name.
    own: usize,
    /// So many names of the image have an entry here, whatever that says.
    covered: usize,
}
impl<N: Called, S: Sys> Folder<N, S> {
    fn new(above: Option<FileNr>) -> Self {
        Folder {
            above,
            names: Map::new(),
            list: Map::new(),
            next: Mark::SECOND_HALF,
            own: 0,
            covered: 0,
        }
    }
}
struct All<N: Called, S: Sys> {
    files: Map<FileNr, State<S>, S>,
    folders: Map<FileNr, Folder<N, S>, S>,
    next: FileNr,
}
impl<N: Called, S: Sys> Law for All<N, S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What a hold has taken out, or hasn't used. It goes after the hold.
#[derive(Default)]
struct Trash(Vec<Box<dyn Any>>);
impl Trash {
    fn takes(&mut self, it: impl Any) {
        self.0.push(Box::new(it))
    }
}
/// How much room a change may need at most.
#[derive(Clone, Copy, Default)]
struct Need {
    names: u32,
    lists: u32,
    folders: u32,
    files: u32,
    records: u32,
}
impl Need {
    /// Whoever keeps a file has brought its record already. Only the mistake needs another one.
    const CHANGE: Need = Need {
        names: 0,
        lists: 0,
        folders: 0,
        files: 0,
        records: cfg!(carrick_planted) as u32,
    };
    /// The name, and its folder's record. What is new, be it a file or a folder.
    const MAKE: Need = Need {
        names: 1,
        lists: 1,
        folders: 2,
        files: 1,
        records: 1,
    };
    /// "Gone" for the name, and for the file.
    const REMOVE: Need = Need {
        names: 1,
        lists: 0,
        folders: 1,
        files: 1,
        records: 0,
    };
    /// Both of them, and the record of what moves.
    const RENAME: Need = Need {
        names: 2,
        lists: 1,
        folders: 3,
        files: 2,
        records: 1,
    };
}
/// That room.
struct Rooms<N: Called, S: Sys> {
    names: Vec<Vacant<N, Entry, S>>,
    lists: Vec<Vacant<Mark, N, S>>,
    folders: Vec<Vacant<FileNr, Folder<N, S>, S>>,
    files: Vec<Vacant<FileNr, State<S>, S>>,
    records: Vec<Ref<Record<S>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    NotThere,
    FolderHasGone,
    HasNames,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Made {
    New(FileNr),
    There(FileNr),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    IsTheirs,
    IsNobodys,
}
struct NeedsTheTurn;

/// Somebody keeps a file: an open one, also while that open still waits, a program that runs, a working folder.
pub struct Keeper<N: Called, S: Sys> {
    layer: &'static Layer<N, S>,
    what: Use,
    /// It's made before the hold, and gets this in it. If it gets none, it never kept anything.
    file: OnceLock<(FileNr, Ref<Record<S>>)>,
}
impl<N: Called, S: Sys> Keeper<N, S> {
    fn file(&self) -> &(FileNr, Ref<Record<S>>) {
        self.file.get().expect("it has got one")
    }
    pub fn nr(&self) -> FileNr {
        self.file().0
    }
    pub fn record(&self) -> &Record<S> {
        &self.file().1
    }
}
impl<N: Called, S: Sys> Pooled for Keeper<N, S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if let Some((nr, _)) = self.file.get() {
            self.layer.lets_go(at, *nr, self.what)
        }
    }
}

pub struct Layer<N: Called, S: Sys> {
    image: Image<N>,
    all: Locked<All<N, S>, TreeL, S>,
    /// "A folder moves."
    moves: Mutex<(), NameL, S>,
    records: &'static Pool<Record<S>>,
    keepers: &'static Pool<Keeper<N, S>>,
}
impl<N: Called, S: Sys> All<N, S> {
    /// What has this name. `below` is what the image has there.
    fn named(
        &self,
        (folder, name): Place<N>,
        below: Option<(FileNr, Kind)>,
    ) -> Option<(FileNr, Kind, InTheList)> {
        let its = self.folders.get(&folder);
        match its.and_then(|its| its.names.get(&name)) {
            Some(Entry::Is(file, kind, place)) => Some((*file, *kind, *place)),
            Some(Entry::Gone) => None,
            None => below.map(|(file, kind)| (file, kind, InTheList::AsInTheImage)),
        }
    }
    fn is_there(&self, image: &Image<N>, folder: FileNr) -> Result<(), No> {
        let gone = match self.files.get(&folder) {
            Some(State::Gone) => !wrong!(AGoneFolderTakesAName),
            Some(State::Has(known)) => !known.has_a_name && !wrong!(AKeptFolderTakesAName),
            None => false,
        };
        if gone || !image.has(folder) && self.folders.get(&folder).is_none() {
            return Err(No::FolderHasGone);
        }
        Ok(())
    }
    fn has_names(&self, image: &Image<N>, folder: FileNr) -> bool {
        let below = if wrong!(NobodyCountsWhatTheImageHas) {
            0
        } else {
            image.names(folder)
        };
        match self.folders.get(&folder) {
            Some(its) => its.own > 0 || its.covered < below,
            None => below > 0,
        }
    }
    /// The folder above one. `None` for the root. The image says where a folder is, unless the layer says something else.
    fn above(&self, image: &Image<N>, folder: FileNr) -> Option<FileNr> {
        let ours = self.folders.get(&folder);
        if ours.is_none() && wrong!(TheClimbStopsAtTheImage) {
            return None;
        }
        if image.has(folder) && wrong!(TheWayUpIsTheImages) {
            return image.above(folder);
        }
        ours.and_then(|its| its.above)
            .or_else(|| image.above(folder))
    }
    /// The layer's own record of a folder.
    fn folder(&mut self, rooms: &mut Rooms<N, S>, nr: FileNr) -> &mut Folder<N, S> {
        if self.folders.get(&nr).is_none() {
            let room = rooms.folders.pop().expect("there is room");
            self.folders.insert(room, nr, Folder::new(None));
        }
        self.folders.get_mut(&nr).expect("it's there")
    }
    /// Takes a name out. If the image has it here, the layer says that it's gone.
    fn takes(
        &mut self,
        rooms: &mut Rooms<N, S>,
        trash: &mut Trash,
        ((folder, name), below): (Place<N>, bool),
    ) {
        let its = self.folder(rooms, folder);
        let old = its.names.take(&name);
        if let Some((room, Entry::Is(_, _, place))) = old {
            trash.takes(room);
            its.own -= 1;
            if let InTheList::Behind(mark) = place {
                trash.takes(its.list.take(&mark))
            }
        } else {
            // The image's own, and nobody has ever touched it.
            its.covered += usize::from(below)
        }
        if below {
            let room = rooms.names.pop().expect("there is room");
            its.names.insert(room, name, Entry::Gone);
        }
    }
    /// Gives a name to a file, whoever has it now. What has it must have been [forgotten](Self::forgets) already.
    ///
    /// **A name that is there and gets another file keeps its place in the list. One that was gone gets a new one.** Somebody may have passed the old place
    /// already, and wouldn't find the file by either of its names.
    fn puts(
        &mut self,
        rooms: &mut Rooms<N, S>,
        trash: &mut Trash,
        ((folder, name), below): (Place<N>, bool),
        (file, kind): (FileNr, Kind),
    ) {
        let its = self.folder(rooms, folder);
        let old = its.names.take(&name);
        let old_place = match &old {
            Some((_, Entry::Is(_, _, place))) => Some(*place),
            Some((_, Entry::Gone)) if wrong!(ANameThatWasGoneGetsItsOldPlace) => {
                Some(InTheList::AsInTheImage)
            }
            Some((_, Entry::Gone)) => None,
            None => below.then_some(InTheList::AsInTheImage),
        };
        let old_place = old_place.filter(|_| !wrong!(ATakenNameGetsANewPlace));
        let (was, is_new) = match &old {
            Some((_, Entry::Is(_, _, place))) => (Some(*place), false),
            Some((_, Entry::Gone)) => (None, false),
            None => (None, true),
        };
        its.covered += usize::from(below && is_new);
        its.own += usize::from(was.is_none());
        let place = old_place.unwrap_or_else(|| {
            if let Some(InTheList::Behind(mark)) = was {
                trash.takes(its.list.take(&mark))
            }
            let mark = its.next;
            its.next = mark.next();
            let room = rooms.lists.pop().expect("there is room");
            its.list.insert(room, mark, name);
            InTheList::Behind(mark)
        });
        trash.takes(old);
        let room = rooms.names.pop().expect("there is room");
        its.names.insert(room, name, Entry::Is(file, kind, place));
        if kind == Kind::Folder {
            self.folder(rooms, file).above = Some(folder)
        }
    }
    /// A file's only name goes.
    fn forgets(
        &mut self,
        image: &Image<N>,
        rooms: &mut Rooms<N, S>,
        trash: &mut Trash,
        file: FileNr,
    ) {
        let above = self.above(image, file);
        trash.takes(self.folders.take(&file));
        match self.files.get_mut(&file) {
            Some(State::Has(known)) => {
                known.has_a_name = false;
                known.was_in = above;
                if known.users == 0 {
                    self.ends(image, trash, file)
                }
            }
            Some(State::Gone) => unreachable!("it had a name"),
            None if image.has(file) && !wrong!(OnlyTheNameIsGone) => {
                let room = rooms.files.pop().expect("there is room");
                self.files.insert(room, file, State::Gone);
            }
            None => {}
        }
    }
    /// A record goes. Where the image has a file that has lost its name, it stays noted.
    fn ends(&mut self, image: &Image<N>, trash: &mut Trash, file: FileNr) {
        let Some(State::Has(known)) = self.files.get(&file) else {
            return;
        };
        if image.has(file) && !known.has_a_name && !wrong!(OnlyTheNameIsGone) {
            let state = self.files.get_mut(&file).expect("it's there");
            trash.takes(std::mem::replace(state, State::Gone))
        } else {
            trash.takes(self.files.take(&file))
        }
    }
    /// It's not as in the image any more. Whoever keeps it goes on with the same record.
    fn has_changed(&mut self, rooms: &mut Rooms<N, S>, trash: &mut Trash, file: FileNr) {
        match self.files.get_mut(&file) {
            Some(State::Has(known)) => {
                known.changed = true;
                if wrong!(AChangeMakesAnotherRecord) {
                    let other = rooms.records.pop().expect("there is room");
                    trash.takes(std::mem::replace(&mut known.record, other))
                }
            }
            Some(State::Gone) => unreachable!("it has a name"),
            None => {
                let room = rooms.files.pop().expect("there is room");
                let record = rooms.records.pop().expect("there is room");
                let known = Known::new(record, true);
                self.files.insert(room, file, State::Has(known));
            }
        }
    }
}
impl<S: Sys> Known<S> {
    fn new(record: Ref<Record<S>>, changed: bool) -> Known<S> {
        Known {
            record,
            users: 0,
            changed,
            has_a_name: true,
            was_in: None,
            note: Note::default(),
        }
    }
}
/// Which file somebody means.
#[derive(Clone, Copy)]
pub enum What<N> {
    Name(Place<N>),
    /// One that they have looked up.
    Looked(FileNr),
}
impl<N: Called, S: Sys> Layer<N, S> {
    pub fn new(image: Image<N>) -> Self {
        Layer {
            image,
            all: Locked::new(All {
                files: Map::new(),
                folders: Map::new(),
                next: Image::<N>::ITS_NUMBERS_END,
            }),
            moves: Mutex::new(()),
            records: Box::leak(Box::new(Pool::new::<S>())),
            keepers: Box::leak(Box::new(Pool::new::<S>())),
        }
    }
    fn record<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Result<Ref<Record<S>>, TakeError> {
        let bytes = Locked::new(Bytes(0));
        Ref::new(at, self.records, Record { bytes })
    }
    fn rooms<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        need: Need,
    ) -> Result<Rooms<N, S>, TakeError> {
        let mut rooms = Rooms {
            names: Vec::new(),
            lists: Vec::new(),
            folders: Vec::new(),
            files: Vec::new(),
            records: Vec::new(),
        };
        for _ in 0..need.names {
            rooms.names.push(Vacant::new(at)?)
        }
        for _ in 0..need.lists {
            rooms.lists.push(Vacant::new(at)?)
        }
        for _ in 0..need.folders {
            rooms.folders.push(Vacant::new(at)?)
        }
        for _ in 0..need.files {
            rooms.files.push(Vacant::new(at)?)
        }
        for _ in 0..need.records {
            rooms.records.push(self.record(at)?)
        }
        Ok(rooms)
    }
    /// What has the name. It takes no memory and leaves nothing.
    pub fn finds<H: Level>(&self, at: &mut At<'_, H>, place: Place<N>) -> Result<FileNr, No> {
        let below = self.image.find(place);
        self.all.with(at, |all, _| {
            if !wrong!(AGoneFolderIsLookedInto) {
                all.is_there(&self.image, place.0)?
            }
            let it = all.named(place, below).ok_or(No::NotThere)?;
            Ok(it.0)
        })
    }
    /// From now on somebody keeps the file. **The record, its user and the note come in one hold.**
    pub fn keeps<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        file: What<N>,
        what: Use,
    ) -> Result<Ref<Keeper<N, S>>, No> {
        // All memory comes first.
        let keeper = Keeper {
            layer: self,
            what,
            file: OnceLock::new(),
        };
        let keeper = Ref::new(at, self.keepers, keeper)?;
        let (mut room, mut new) = (Some(Vacant::new(at)?), Some(self.record(at)?));
        let mut trash = Trash::default();
        let below = match file {
            What::Name(place) => self.image.find(place),
            What::Looked(_) => None,
        };
        // Finds the record or puts the new one in, and asks the note.
        let mut looks = |all: &mut All<N, S>| {
            let nr = match file {
                What::Name(place) => {
                    all.is_there(&self.image, place.0)?;
                    all.named(place, below).ok_or(No::NotThere)?.0
                }
                What::Looked(nr) => nr,
            };
            if all.files.get(&nr).is_none() {
                // A folder of the layer's own has no state until somebody keeps it.
                if !self.image.has(nr) && all.folders.get(&nr).is_none() {
                    return Err(No::NotThere);
                }
                let room = room.take().expect("it's here");
                let known = Known::new(new.take().expect("it's here"), false);
                all.files.insert(room, nr, State::Has(known));
            }
            match all.files.get(&nr) {
                Some(State::Has(known)) if known.has_a_name || wrong!(ANamelessFileIsFound) => {
                    let is_new = new.is_none() || wrong!(ARefusedOneTakesTheRecordAlong);
                    let record = known.record.clone();
                    if let Err(why) = known.note.lets(what) {
                        // Nobody else knows a record that came just now. An older one may have what somebody has written.
                        let goes =
                            is_new || wrong!(ARefusedOneTakesWhatWasWritten) && known.users == 0;
                        if goes && !wrong!(ARefusedOneLeavesItsRecord) {
                            trash.takes((all.files.take(&nr), record))
                        }
                        return Err(why);
                    }
                    Ok((nr, record))
                }
                Some(State::Has(_) | State::Gone) | None => Err(No::NotThere),
            }
        };
        let change = |all: &mut All<N, S>, nr: FileNr, how: fn(&mut Known<S>, Use)| {
            if let Some(State::Has(known)) = all.files.get_mut(&nr) {
                how(known, what)
            }
        };
        let counts: fn(&mut Known<S>, Use) = |known, _| known.users += 1;
        let notes: fn(&mut Known<S>, Use) = |known, what| known.note.begins(what);
        let later = if wrong!(TheUserCountsInALaterHold) {
            Some(counts)
        } else if wrong!(TheNoteComesInALaterHold) {
            Some(notes)
        } else {
            None
        };
        let its = self.all.with(at, |all, _| {
            let its = looks(all)?;
            if !wrong!(TheUserCountsInALaterHold) {
                change(all, its.0, counts)
            }
            if !wrong!(TheNoteComesInALaterHold) {
                change(all, its.0, notes)
            }
            Ok::<_, No>(its)
        })?;
        if let Some(how) = later {
            self.all.with(at, |all, _| change(all, its.0, how))
        }
        assert!(keeper.file.set(its).is_ok(), "it keeps one file");
        Ok(keeper)
    }
    fn lets_go(&self, at: &mut At<'_, Drain>, nr: FileNr, what: Use) {
        let mut trash = Trash::default();
        let goes = |all: &mut All<N, S>| {
            let Some(State::Has(known)) = all.files.get_mut(&nr) else {
                unreachable!("somebody keeps it, and nobody finds its record")
            };
            known.note.ends(what);
            known.users -= 1;
            known.users == 0 && !(known.changed && known.has_a_name)
        };
        if wrong!(TheLastUserTakesTwoHolds) {
            if self.all.with(at, |all, _| goes(all)) {
                self.all
                    .with(at, |all, _| all.ends(&self.image, &mut trash, nr))
            }
            return;
        }
        self.all.with(at, |all, _| {
            if goes(all) {
                all.ends(&self.image, &mut trash, nr)
            }
        })
    }
    /// Writes to a file, and then lets go of it. **Whoever writes says that it has changed while they still keep it.** Otherwise it would go with its last
    /// user, and with it all that they have written.
    pub fn writes_and_goes<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        keeper: Ref<Keeper<N, S>>,
        what: u32,
    ) -> Result<(), No> {
        let record = keeper.record();
        record.bytes.with(at, |bytes, _| bytes.0 = what);
        if wrong!(AWriterSaysNothing) {
            return Ok(());
        }
        self.changes(at, &keeper)
    }
    /// Its rights, its owner or its times.
    pub fn changes<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        keeper: &Keeper<N, S>,
    ) -> Result<(), No> {
        let (mut rooms, mut trash) = (self.rooms(at, Need::CHANGE)?, Trash::default());
        self.all.with(at, |all, _| {
            if let Some(State::Has(_)) = all.files.get(&keeper.nr()) {
                all.has_changed(&mut rooms, &mut trash, keeper.nr())
            }
        });
        Ok(())
    }
    pub fn makes<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        place: Place<N>,
        kind: Kind,
    ) -> Result<Made, No> {
        let (mut rooms, mut trash) = (self.rooms(at, Need::MAKE)?, Trash::default());
        let below = self.image.find(place);
        self.all.with(at, |all, _| {
            all.is_there(&self.image, place.0)?;
            if let Some((file, ..)) = all.named(place, below) {
                return Ok(Made::There(file));
            }
            let nr = match below {
                Some((old, Kind::Folder)) if wrong!(AFolderMadeAgainIsTheOldOne) => {
                    trash.takes(all.files.take(&old));
                    old
                }
                Some(_) | None => {
                    let nr = all.next;
                    all.next = FileNr(nr.0 + 1);
                    nr
                }
            };
            let to = (place, below.is_some());
            all.puts(&mut rooms, &mut trash, to, (nr, kind));
            if kind == Kind::File {
                all.has_changed(&mut rooms, &mut trash, nr)
            }
            Ok(Made::New(nr))
        })
    }
    pub fn removes<H: MayAllocate>(&self, at: &mut At<'_, H>, place: Place<N>) -> Result<(), No> {
        let (mut rooms, mut trash) = (self.rooms(at, Need::REMOVE)?, Trash::default());
        let below = self.image.find(place);
        let looks = |all: &All<N, S>| {
            if !wrong!(ARemoveDoesntAskTheFolder) {
                all.is_there(&self.image, place.0)?
            }
            let (file, kind, _) = all.named(place, below).ok_or(No::NotThere)?;
            if kind == Kind::Folder && all.has_names(&self.image, file) {
                return Err(No::HasNames);
            }
            Ok(file)
        };
        let before = self.all.with(at, |all, _| {
            if wrong!(ItWasEmptyBefore) {
                looks(all).map(Some)
            } else {
                Ok(None)
            }
        })?;
        self.all.with(at, |all, _| {
            let file = before.map_or_else(|| looks(all), Ok)?;
            all.takes(&mut rooms, &mut trash, (place, below.is_some()));
            all.forgets(&self.image, &mut rooms, &mut trash, file);
            Ok(())
        })
    }
    /// It copies nothing. A folder takes the turn "a folder moves" first.
    pub fn renames<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (from, to): (Place<N>, Place<N>),
    ) -> Result<(), No> {
        if let Ok(done) = self.moves(at, (from, to), Turn::IsNobodys) {
            return done;
        }
        self.moves.with(at, me, Until::default(), |(), at| {
            let what = self.finds(at, from)?;
            self.climbs(at, to.0, what)?;
            let done = self.moves(at, (from, to), Turn::IsTheirs);
            done.unwrap_or_else(|NeedsTheTurn| unreachable!("it's theirs"))
        })?
    }
    /// From the target to the top, one folder in each hold: `what` isn't there.
    fn climbs<H: Level>(&self, at: &mut At<'_, H>, from: FileNr, what: FileNr) -> Result<(), No> {
        let mut here = Some(from);
        while let Some(folder) = here {
            if folder == what {
                return Err(No::IntoItself);
            }
            here = self.all.with(at, |all, _| {
                all.is_there(&self.image, folder)?;
                Ok::<_, No>(all.above(&self.image, folder))
            })?
        }
        Ok(())
    }
    fn moves<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        (from, to): (Place<N>, Place<N>),
        turn: Turn,
    ) -> Result<Result<(), No>, NeedsTheTurn> {
        let mut trash = Trash::default();
        let mut rooms = match self.rooms(at, Need::RENAME) {
            Ok(rooms) => rooms,
            Err(why) => return Ok(Err(why.into())),
        };
        let [from_below, to_below] = [from, to].map(|place| self.image.find(place));
        let is_theirs = turn == Turn::IsTheirs || wrong!(ImageFoldersMoveWithoutATurn);
        let mut done = |all: &mut All<N, S>| {
            if !wrong!(ARenameDoesntAskTheSource) {
                all.is_there(&self.image, from.0)?
            }
            if !wrong!(ARenameDoesntAskTheTarget) {
                all.is_there(&self.image, to.0)?
            }
            let (file, kind, _) = all.named(from, from_below).ok_or(No::NotThere)?;
            if kind == Kind::Folder && !is_theirs {
                return Ok(Err(NeedsTheTurn));
            }
            if let Some((there, its_kind, _)) = all.named(to, to_below) {
                if there == file {
                    return Ok(Ok(()));
                }
                let is_full = its_kind == Kind::Folder
                    && if wrong!(ARenameCountsOnlyTheLayersNames) {
                        all.folders.get(&there).is_some_and(|its| its.own > 0)
                    } else {
                        all.has_names(&self.image, there)
                    };
                if is_full && !wrong!(AFullFolderIsReplaced) {
                    return Err(No::HasNames);
                }
                if !(its_kind == Kind::File && wrong!(AReplacedFileStays)) {
                    all.forgets(&self.image, &mut rooms, &mut trash, there)
                }
            }
            let (from, to) = ((from, from_below.is_some()), (to, to_below.is_some()));
            all.takes(&mut rooms, &mut trash, from);
            all.puts(&mut rooms, &mut trash, to, (file, kind));
            if kind == Kind::File {
                all.has_changed(&mut rooms, &mut trash, file)
            }
            Ok(Ok(()))
        };
        match self.all.with(at, |all, _| done(all)) {
            Ok(Err(NeedsTheTurn)) => Err(NeedsTheTurn),
            Ok(Ok(())) => Ok(Ok(())),
            Err(why) => Ok(Err(why)),
        }
    }
    /// The folder that a folder is in, and `None` for the root. One that has been removed says where it was, as long as somebody keeps it. That folder may have
    /// gone too by now.
    pub fn above<H: Level>(
        &self,
        at: &mut At<'_, H>,
        folder: FileNr,
    ) -> Result<Option<FileNr>, No> {
        self.all.with(at, |all, _| match all.files.get(&folder) {
            Some(State::Has(known)) if !known.has_a_name => {
                Ok(if wrong!(AKeptFolderForgetsItsPlace) {
                    self.image.above(folder)
                } else {
                    known.was_in
                })
            }
            Some(State::Has(_) | State::Gone) | None => {
                if !wrong!(TheWayUpDoesntAskTheFolder) {
                    all.is_there(&self.image, folder)?
                }
                Ok(all.above(&self.image, folder))
            }
        })
    }
    /// The mark of the folder's newest name. Whoever lists it asks that as they begin, and goes no further. Otherwise somebody who gives each name that comes
    /// another one would never be done.
    pub fn last_mark<H: Level>(&self, at: &mut At<'_, H>, folder: FileNr) -> Result<Mark, No> {
        self.all.with(at, |all, _| {
            all.is_there(&self.image, folder)?;
            let next = all.folders.get(&folder).map(|its| its.next);
            let next = next.unwrap_or(Mark::SECOND_HALF);
            Ok(if wrong!(AListOverAnImageHasNoEnd) {
                Mark(u64::MAX)
            } else {
                Mark(next.0 - 1)
            })
        })
    }
    /// The next name behind a mark, in one hold. `None` at the end.
    ///
    /// The first half passes over each name that isn't where the image has it any more.
    pub fn lists<H: Level>(
        &self,
        at: &mut At<'_, H>,
        folder: FileNr,
        mut behind: Mark,
    ) -> Result<Option<(Mark, N, FileNr)>, No> {
        let is_there = |all: &All<N, S>| {
            if wrong!(AListDoesntAskTheFolder) {
                return Ok(());
            }
            all.is_there(&self.image, folder)
        };
        while behind < Mark::SECOND_HALF {
            let Some((mark, name, file)) = self.image.behind(folder, behind) else {
                behind = Mark(Mark::SECOND_HALF.0 - 1);
                break;
            };
            let below = Some((file, Kind::File));
            let it = self.all.with(at, |all, _| {
                is_there(all)?;
                Ok::<_, No>(all.named((folder, name), below))
            })?;
            if let Some((file, _, InTheList::AsInTheImage)) = it {
                return Ok(Some((mark, name, file)));
            }
            behind = mark
        }
        self.all.with(at, |all, _| {
            is_there(all)?;
            let Some(its) = all.folders.get(&folder) else {
                return Ok(None);
            };
            let Some((mark, name)) = its.list.starting_at(&behind.next()) else {
                return Ok(None);
            };
            let Some(Entry::Is(file, ..)) = its.names.get(name) else {
                unreachable!("what is listed is there")
            };
            Ok(Some((*mark, *name, *file)))
        })
    }
    /// Is all as it should be? For a test, while nobody else is here and nobody keeps anything.
    pub fn check<H: Level>(&self, at: &mut At<'_, H>) -> Result<(), &'static str> {
        self.all.with(at, |all, _| {
            let mut next = FileNr(0);
            while let Some((&nr, state)) = all.files.starting_at(&next) {
                if let State::Has(known) = state
                    && (known.users > 0 || !known.changed || !known.has_a_name)
                {
                    return Err("a record is left");
                }
                next = FileNr(nr.0 + 1)
            }
            let mut next = FileNr(0);
            while let Some((&nr, folder)) = all.folders.starting_at(&next) {
                if matches!(all.files.get(&nr), Some(State::Gone)) {
                    return Err("a folder has gone, and has a name in it");
                }
                // To the top, in no more steps than there are numbers.
                let mut way = (0..all.next.0).scan(Some(nr), |here, _| {
                    *here = here.and_then(|nr| {
                        let ours = all.folders.get(&nr).and_then(|its| its.above);
                        ours.or_else(|| self.image.above(nr))
                    });
                    Some(*here)
                });
                if way.all(|here| here.is_some()) {
                    return Err("a folder is below itself");
                }
                let (mut own, mut covered) = (0, 0);
                let mut mark = Mark::START;
                while let Some((at, name, _)) = self.image.behind(nr, mark) {
                    let entry = folder.names.get(&name);
                    let as_before = matches!(entry, Some(Entry::Is(.., InTheList::AsInTheImage)));
                    own += usize::from(as_before);
                    covered += usize::from(entry.is_some());
                    mark = at
                }
                let mut mark = Mark::SECOND_HALF;
                while let Some((at, name)) = folder.list.starting_at(&mark) {
                    let place = InTheList::Behind(*at);
                    let its = folder.names.get(name);
                    if !matches!(its, Some(Entry::Is(.., its)) if *its == place) {
                        return Err("a name is in the list, and isn't there");
                    }
                    own += 1;
                    mark = at.next()
                }
                if (own, covered) != (folder.own, folder.covered) {
                    return Err("a folder has lost count of its names");
                }
                next = FileNr(nr.0 + 1)
            }
            Ok(())
        })
    }
    /// All of it goes. The code does it in parts, as `trees.rs` has it.
    pub fn ends<H: Level>(&self, at: &mut At<'_, H>) {
        let (files, folders) = self.all.with(at, |all, _| {
            (
                std::mem::take(&mut all.files),
                std::mem::take(&mut all.folders),
            )
        });
        drop((files, folders))
    }
    pub fn records(&self) -> usize {
        self.records.live()
    }
}
