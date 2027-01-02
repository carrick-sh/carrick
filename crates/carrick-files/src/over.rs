//! The names of a layer over a tree that nobody changes, and who keeps which file (plan of 6.6 on #5819, sections 1, 2 and 4).
//!
//! **Only what differs from the tree below is here.** A file, a folder or a name without a record is as it is below.
//!
//! **One lock has all of it,** and each change is one hold. Memory and nearly all questions to the tree below come before a hold. What a hold takes out
//! goes after it.
//!
//! **Files and entries go by number:** the one from below, or a new one above all of those. No number comes twice.
//!
//! **Whoever finds a file keeps it from that same hold on.** Otherwise somebody could remove it, or give its name to another one, before the finder is done. They
//! would hear that nothing has that name, and there was something all the time.
//!
//! **Whoever keeps a file has a small object of their own,** a [`Keeper`]. To get it counts one more, in the hold that looks. Its end at a drain point
//! counts one less, and the last one takes the record out in that same hold. So the last user and the next one are two holds of one lock, and nothing is
//! ever half gone. Somebody who was refused goes the same way.
//!
//! **A name of the tree below that is removed leaves "gone" in its folder, and a file that has lost its last name is gone by its number too.** Otherwise
//! whoever knows that number would still find it.
//!
//! **A list has two halves:** the names that the tree below has in the folder, where it has them, and then the layer's own, in the order in which they came.
//! A name that was gone and comes again is at the end of the second half. Somebody may have passed its old place already, and would miss a file that is there. A name
//! that is there all the time and gets another file keeps its place, also one in the first half.
//!
//! **A file of the tree below may get a name of the layer's own.** Then it has a record here, and the room for "gone" waits in it, because the tree below knows
//! nothing of that name, and its removal brings nothing. Whoever gives the name brings the room. No other way to a record has to know of it.
//!
//! **A file of the tree below gets bytes of its own when somebody opens it for writing:** `first_open.rs`. How a name moves is in `renames.rs`.
//!
//! The model in `tests/model` runs this file, with names of one letter.
use super::{
    Attr, Change, ChangeEnd, EntryNr, FileEnd, FileId, FileNr, Found, HasNames, Kind, Look,
    LookAtChange, LookAtMove, Mapped, Mark, Name, NewTimes, Notes, OwnerBytes, Seen, SeenMove,
    SeenNew, SeenNode, Stamps, Times, TreeId, WallTime, Whose,
    names::{Begins, Called, Few, Left, NO_ENTRY, Was, behind},
    wrong,
};
use carrick_kernel::parts::{Ends, Portions};
use carrick_mem::{Array, Map, Pool, Pooled, Purse, Ref, Share, Sys, TakeError, Vacant};
use carrick_sync::{
    At, AtomU64, Drain, Law, Level, Locked, MayAllocate, Mutex, NameL, ObjectL, TreeL,
};
use carrick_wire::{Ticks, must};
use core::{mem::replace, sync::atomic::Ordering::Relaxed};

#[path = "first_open.rs"]
mod first_open;
pub use first_open::{Came, Sets, Turn};
#[path = "renames.rs"]
mod renames;
pub use renames::Moves;

/// What is asked of the tree below in a hold, because it depends on what is found there: [`Frozen`](super::Frozen) has the rules.
pub trait Below: Send + Sync + 'static {
    /// What the bytes of a file of the layer's own are in.
    type Bytes: ItsBytes;
    fn free_numbers(&self) -> Found;
    /// Bare: how many names a folder has.
    fn count(&self, folder: FileNr) -> Result<u64, FileEnd>;
    /// The folder above one. The root's is the root.
    fn folder_above(&self, folder: FileNr) -> Result<FileNr, FileEnd>;
    /// What an entry of the image is called, for a [look](SeenNode::name). `None` is for the names of a model, which have no bytes.
    fn called(&self, _: EntryNr) -> Option<Name<'_>> {
        None
    }
}
/// The bytes that a file has of its own. They have locks of their own, and nobody asks for one of those here.
pub trait ItsBytes: Clone + Send + Sync + 'static {
    /// As it is now, for whoever only looks.
    ///
    /// Bare: a file's length in bytes.
    fn length_at_a_glance(&self) -> u64;
    fn mapped(&self) -> Mapped;
    /// When a program last touched them to write there through a mapping, by the counter.
    fn last_touch(&self) -> Ticks;
}
/// What the tree below has by a name. Its number there is in the attributes, and the tree in those is the layer.
#[derive(Clone, Copy)]
pub struct Before {
    pub entry: EntryNr,
    pub attr: Attr,
}
impl Before {
    fn file(&self) -> FileNr {
        FileNr(self.attr.id.nr)
    }
}
/// A name in a folder, with all that the tree below says of both. That comes before the hold.
#[derive(Clone, Copy)]
pub struct Place<'a, N: Called> {
    pub folder: FileNr,
    /// `None` for a folder of the layer's own.
    pub its: Option<&'a Attr>,
    pub name: N::Asked<'a>,
    pub below: Option<&'a Before>,
}
/// Who asks about a file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Has {
    /// That is all they know. Once it has no name, they find nothing.
    ItsNumber,
    /// They keep it.
    TheFile,
}
/// Which entry somebody means.
#[derive(Clone, Copy)]
pub enum Aim<'a, N: Called> {
    Name(Place<'a, N>),
    /// The one by which something was opened. If the tree below has it, that's where.
    Entry(EntryNr, Option<Place<'a, N>>),
}
/// What somebody wants to keep.
#[derive(Clone, Copy)]
pub enum Wants<'a, N: Called> {
    Name(Place<'a, N>),
    /// One whose number they know, and what the tree below says of it.
    Looked(FileNr, Option<&'a Attr>),
}

/// What the layer says of a file itself, if that's something else than the tree below does.
struct Own<B: Below, S: Sys> {
    kind: Kind,
    /// Without the touches that came after [`touched`](Own::touched). [`Own::times`] has those too.
    times: Times,
    /// The last [touch through a mapping](ItsBytes::last_touch) that `times` knows of.
    touched: Ticks,
    /// As long as it has no bytes of its own.
    ///
    /// Bare: as in [`Attr`].
    size: u64,
    /// A file of the tree below gets them with the [first open for writing](Over::gets_its_own), and a new one has them from its first day.
    bytes: Option<B::Bytes>,
    /// Bare: as in [`Attr`]. 0 once it has no name.
    links: u32,
    runnable: bool,
    /// Of each personality.
    owners: [OwnerBytes; 2],
    /// Room to write down that the file is gone. One of the tree below has it as soon as a name of the layer's own leads to it.
    gone: RoomToGo<S>,
    _share: Share<S>,
}
impl<B: Below, S: Sys> Own<B, S> {
    fn of(below: &Attr, share: Share<S>) -> Self {
        Own {
            kind: below.kind,
            times: below.times,
            touched: Ticks(0),
            size: below.size,
            bytes: None,
            links: below.links,
            runnable: below.runnable,
            owners: [below.owner; 2],
            gone: None,
            _share: share,
        }
    }
    fn new((its, bytes): (&Begins, Option<B::Bytes>), whose: Whose, share: Share<S>) -> Self {
        let mut own = Own {
            kind: its.kind,
            times: Times::all(WallTime(0)).with(its.stamps.node),
            touched: Ticks(0),
            size: 0,
            bytes,
            links: if its.kind == Kind::Folder { 2 } else { 1 },
            runnable: its.runnable,
            owners: [OwnerBytes::ZERO; 2],
            gone: None,
            _share: share,
        };
        *own.owner(whose) = its.owner;
        own
    }
    fn owner(&mut self, whose: Whose) -> &mut OwnerBytes {
        let [first, second] = &mut self.owners;
        match whose {
            Whose::First => first,
            Whose::Second if wrong!(TheSecondsOwnerIsTheFirsts) => first,
            Whose::Second => second,
        }
    }
    fn attr(&self, id: FileId, whose: Whose) -> Attr {
        let [first, second] = self.owners;
        Attr {
            id,
            kind: self.kind,
            size: (self.bytes.as_ref()).map_or(self.size, |bytes| bytes.length_at_a_glance()),
            links: self.links,
            times: self.times(),
            runnable: self.runnable,
            owner: match whose {
                Whose::First => first,
                Whose::Second => second,
            },
        }
    }
    fn last_touch(&self) -> Ticks {
        self.bytes
            .as_ref()
            .map_or(Ticks(0), |bytes| bytes.last_touch())
    }
    /// A program that writes through a mapping leaves the time at the bytes, and no more, because its touch has other locks. So whoever looks asks there too.
    fn times(&self) -> Times {
        let last = self.last_touch();
        if last <= self.touched || wrong!(AMappingLeavesALayersTimes) {
            return self.times;
        }
        let then = Some(S::wall_at(last));
        self.times.with(NewTimes {
            written: then,
            changed: then,
            ..NewTimes::default()
        })
    }
    /// The touches from before come first. So a time that is set by hand later stays.
    fn stamp(&mut self, new: NewTimes) {
        let (last, times) = (self.last_touch(), self.times());
        if !wrong!(ATimeByHandInALayerForgetsTheTouch) {
            self.touched = last
        }
        self.times = times.with(new)
    }
    /// A name goes. It's the last one of a folder.
    fn loses_a_name(&mut self) {
        self.links = match self.kind {
            Kind::Folder => 0,
            Kind::File | Kind::Link | Kind::Special => self.links.saturating_sub(1),
        }
    }
}
/// Where a name is in the list of its folder.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InTheList {
    /// Where the tree below has this name. It has been there all the time, and leads to another file now.
    AsBelow,
    /// In the layer's half.
    At(Mark),
}
enum Is<S: Sys> {
    There {
        entry: EntryNr,
        file: FileNr,
        place: InTheList,
        /// Of a place in the layer's half, and of the one where the entry is found by its number.
        _share: Share<S>,
    },
    Gone,
}
struct Entry<S: Sys> {
    is: Is<S>,
    /// The tree below has this name here too. So if it goes, "gone" stays.
    covers: bool,
    _share: Share<S>,
}
struct Folder<N: Called, B: Below, S: Sys> {
    /// Where one of the layer's own is, and what it's called there. `None` for one that is where the tree below has it.
    above: Option<(FileNr, N)>,
    names: Map<N, Entry<S>, S>,
    list: Map<Mark, N, S>,
    /// Only the order of marks means anything. Some may be left out, and nobody counts on them being one after the other.
    next: Mark,
    /// Bare: so many entries have a file.
    own: u64,
    /// Bare: so many names of the tree below have an entry here, whatever that says.
    covered: u64,
    /// What its end needs. One of the layer's own has it from its first day.
    rest: Option<ItsRest<N, B, S>>,
    _share: Share<S>,
}
impl<N: Called, B: Below, S: Sys> Folder<N, B, S> {
    fn new(above: Option<(FileNr, N)>, rest: Option<ItsRest<N, B, S>>, share: Share<S>) -> Self {
        Folder {
            above,
            names: Map::new(),
            list: Map::new(),
            next: Mark::SECOND_HALF,
            own: 0,
            covered: 0,
            rest,
            _share: share,
        }
    }
}
/// Somebody keeps the file.
struct Known<N: Called, B: Below, S: Sys> {
    /// Bare: how many do. Only a hold changes that.
    users: u32,
    notes: Notes,
    /// Whose turn it is to copy the file. It comes with the first one who has to, and goes as soon as the file has bytes of its own.
    turn: Option<Ref<Turn<S>>>,
    /// For a folder that has been removed.
    rest: Option<ItsRest<N, B, S>>,
}
/// A name in a folder.
type Named<N> = (FileNr, N);
struct All<N: Called, B: Below, S: Sys> {
    /// All records count here, from the hold in which they come.
    purse: Ref<Purse<S>>,
    kept: Map<FileNr, Known<N, B, S>, S>,
    own: Map<FileNr, Own<B, S>, S>,
    /// Files and folders of the tree below that have no name any more.
    gone: Map<FileNr, Share<S>, S>,
    folders: Map<FileNr, Folder<N, B, S>, S>,
    /// Where the layer's own entries are.
    places: Map<EntryNr, Named<N>, S>,
    /// The first numbers that are the layer's own.
    first: Found,
    next: Found,
    /// Bare: so many files have been made, and so many have lost their last name.
    made: u64,
    /// Bare: see [`made`](Self::made).
    lost: u64,
}
impl<N: Called, B: Below, S: Sys> Law for All<N, B, S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// What a removed folder leaves. Both may be long: an empty folder can have "gone" for 100,000 names, and the folder above may have been removed too, and the
/// one above that. So it goes in portions, and each such folder is a part of its own.
///
/// It's made with a folder, or before the hold that removes one of the tree below, because a folder's end can't ask for memory.
pub struct Rest<N: Called, B: Below, S: Sys>(Locked<ItsNames<N, B, S>, ObjectL, S>);
type ItsRest<N, B, S> = Ref<Portions<Rest<N, B, S>, S>>;
struct ItsNames<N: Called, B: Below, S: Sys> {
    /// Keeps the folder above for whoever works in this one. On Linux `..` goes on there, also if that one has been removed since.
    above: Option<Keeps<N, B, S>>,
    /// For the record of that one.
    room: Room<FileNr, Known<N, B, S>, S>,
    folder: Option<Folder<N, B, S>>,
    few: usize,
}
impl<N: Called, B: Below, S: Sys> Law for ItsNames<N, B, S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<N: Called, B: Below, S: Sys> Ends<S> for Rest<N, B, S> {
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        let few = self.0.with(at, |rest, _| rest.few);
        for _ in 0..few {
            let (_name, _folder, _above, left) = self.0.with(at, |rest, _| {
                let name = rest.folder.as_mut().and_then(|folder| {
                    let name = folder.names.first()?.0.clone();
                    folder.names.take(&name)
                });
                if name.is_some() {
                    return (name, None, None, Left::More);
                }
                (None, rest.folder.take(), rest.above.take(), Left::Nothing)
            });
            if left == Left::Nothing {
                return false;
            }
        }
        true
    }
}

/// Somebody keeps a file, until this goes: an open one, a program that runs, a working folder.
pub struct Keeper<N: Called, B: Below, S: Sys> {
    of: Names<N, B, S>,
    /// Bare: an atom has only numbers. 0 until a hold has counted it, and that is before anybody else has it.
    file: S::U64,
    /// Where it was found by a name.
    pub folder: Option<FileNr>,
    later: Locked<Later<N, B, S>, ObjectL, S>,
    _share: Share<S>,
}
/// What somebody has who keeps a file.
pub type Keeps<N, B, S> = Ref<Keeper<N, B, S>>;
/// What somebody has found, by which entry, and that they keep it.
pub type Kept<N, B, S> = (EntryNr, Keeps<N, B, S>);
/// What has a name now, and whether it was there before.
pub type MadeHere<N, B, S> = (Was, EntryNr, Keeps<N, B, S>);
/// The names of one layer. Each keeper keeps them.
pub type Names<N, B, S> = Ref<Portions<Over<N, B, S>, S>>;
/// What a removal at a drain point needs.
struct Later<N: Called, B: Below, S: Sys>(Removals<N, B, S>);
impl<N: Called, B: Below, S: Sys> Law for Later<N, B, S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<N: Called, B: Below, S: Sys> Pooled for Keeper<N, B, S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if let Some(file) = self.counted() {
            self.of.loses(at, file)
        }
    }
}
impl<N: Called, B: Below, S: Sys> Keeper<N, B, S> {
    /// Each of them counts for a record too, though those of one file share it. So nobody has to say who had it first.
    ///
    /// Bare: so many bytes of its own, and so many of the record.
    pub const SIZES: [usize; 2] = [
        size_of::<Keeper<N, B, S>>(),
        size_of::<(FileNr, Known<N, B, S>)>(),
    ];
    fn counted(&self) -> Option<FileNr> {
        Some(FileNr(self.file.load(Relaxed))).filter(|nr| nr.0 != 0)
    }
    pub fn file(&self) -> FileNr {
        must(self.counted(), "who has it was counted")
    }
    /// For [`Over::removes_now`]. It's for an entry that the tree below has. Another one that is there by now needs nothing. Keeping what belongs to another
    /// entry would change nothing but memory: the removal compares the entry, and never uses it then.
    pub fn removes_later<H: Level>(
        &self,
        at: &mut At<'_, H>,
        entry: EntryNr,
        mut needs: Removals<N, B, S>,
    ) {
        if needs.first().is_some_and(|it| it.below.entry == entry) {
            (self.later).with(at, |later, _| core::mem::swap(&mut later.0, &mut needs))
        }
    }
}

/// Room for a record. It's taken once it's used, and what is left goes after the hold.
type Room<K, V, S> = Option<Vacant<K, V, S>>;
/// Room to write down that a file of the tree below has no name any more.
type RoomToGo<S> = Room<FileNr, Share<S>, S>;
/// What a look-up needs: who keeps the file then, and room for its record.
pub struct ToFind<N: Called, B: Below, S: Sys> {
    keeper: Keeps<N, B, S>,
    room: Room<FileNr, Known<N, B, S>, S>,
}
/// A record that was taken out, and its room.
type Taken<K, V, S> = Option<(Vacant<K, V, S>, V)>;
/// What the record of a folder needs that has none yet.
struct FolderRoom<N: Called, B: Below, S: Sys> {
    folder: Room<FileNr, Folder<N, B, S>, S>,
    own: Room<FileNr, Own<B, S>, S>,
}
/// All that a name of the layer's own needs.
struct ForAName<N: Called, B: Below, S: Sys> {
    name: N,
    names: Room<N, Entry<S>, S>,
    list: Room<Mark, N, S>,
    place: Room<EntryNr, Named<N>, S>,
    /// Of the folder that it goes into.
    its_room: FolderRoom<N, B, S>,
}
/// All that something new needs.
struct Needs<N: Called, B: Below, S: Sys> {
    name: ForAName<N, B, S>,
    own: Room<FileNr, Own<B, S>, S>,
    folder: Room<FileNr, Folder<N, B, S>, S>,
    rest: Option<ItsRest<N, B, S>>,
    bytes: Option<B::Bytes>,
}
/// All that a name of the tree below needs to go. One of the layer's own needs nothing.
pub struct Rooms<N: Called, B: Below, S: Sys> {
    name: N,
    names: Room<N, Entry<S>, S>,
    gone: RoomToGo<S>,
    own: Room<FileNr, Own<B, S>, S>,
    /// Only for a folder that moves: where it is from now on.
    folder: Room<FileNr, Folder<N, B, S>, S>,
    rest: Option<ItsRest<N, B, S>>,
    /// Of the folder that it's in.
    its_room: FolderRoom<N, B, S>,
}
/// That, and all that the tree below says: [later](Keeper::removes_later) nobody can ask it.
pub struct Removal<N: Called, B: Below, S: Sys> {
    folder: FileNr,
    its: Attr,
    below: Before,
    pub rooms: Rooms<N, B, S>,
    _share: Share<S>,
}
/// One of them or none. It has a piece of the heap, because it's large, and few of those who keep a file want it.
pub type Removals<N, B, S> = Array<Removal<N, B, S>, S>;
/// An entry that is there.
struct Here<N> {
    folder: FileNr,
    /// As the layer's own map has it. `None` for a name that only the tree below has.
    name: Option<N>,
    entry: EntryNr,
    file: FileNr,
}
/// What a look sees an entry called: by the layer's own name for it, or else by that of the tree below.
fn shown<'a, N: Called>(
    below: &'a impl Below,
    entry: EntryNr,
    own: Option<&'a N>,
) -> Option<Name<'a>> {
    match own {
        Some(own) => own.shown(),
        None if wrong!(ALookSeesNoNameOfTheImage) => None,
        None => below.called(entry),
    }
}
/// What a look sees.
struct Sees<N> {
    folder: Option<Attr>,
    attr: Attr,
    entry: Option<EntryNr>,
    /// As in [`Here`].
    name: Option<N>,
    names: HasNames,
    mapped: Mapped,
}
impl<N> Sees<N> {
    fn file(&self) -> FileNr {
        FileNr(self.attr.id.nr)
    }
    fn node<'a>(&'a self, below: &'a impl Below, notes: &'a mut Notes) -> SeenNode<'a>
    where
        N: Called,
    {
        SeenNode {
            attr: &self.attr,
            entry: self.entry,
            name: (self.entry).and_then(|entry| shown(below, entry, self.name.as_ref())),
            names: self.names,
            mapped: self.mapped,
            notes: Some(notes),
        }
    }
}
/// What has left the maps. Whoever took it out drops it after the hold.
struct Out<N: Called, B: Below, S: Sys> {
    _was: Option<Is<S>>,
    _name: Taken<N, Entry<S>, S>,
    _listed: Taken<Mark, N, S>,
    _place: Taken<EntryNr, Named<N>, S>,
    _own: Taken<FileNr, Own<B, S>, S>,
    _gone: Option<Share<S>>,
    _folder: Option<Folder<N, B, S>>,
    /// Of a folder that nobody keeps.
    rest: Option<ItsRest<N, B, S>>,
}
impl<N: Called, B: Below, S: Sys> Out<N, B, S> {
    const fn nothing() -> Self {
        Out {
            _was: None,
            _name: None,
            _listed: None,
            _place: None,
            _own: None,
            _gone: None,
            _folder: None,
            rest: None,
        }
    }
}
/// What a name that somebody gives away had before. It's dropped after the hold.
struct Replaced<N: Called, S: Sys> {
    _is: Option<Is<S>>,
    _place: Option<Named<N>>,
    _above: Option<Named<N>>,
}
impl<N: Called, S: Sys> Replaced<N, S> {
    const fn nothing() -> Self {
        Replaced {
            _is: None,
            _place: None,
            _above: None,
        }
    }
}
/// What has a name where the tree below has it in the list.
pub struct ListsBelow {
    pub file: FileNr,
    /// What the layer's own record says of it. `None` if it's as the tree below says.
    pub its: Option<(Kind, OwnerBytes)>,
}
/// One of the layer's own names.
pub struct Lists<'a, N> {
    pub name: &'a N,
    pub file: FileNr,
    pub kind: Kind,
    pub owner: OwnerBytes,
    /// Behind this name.
    pub mark: Mark,
}
/// Where keepers and what folders leave come from.
pub struct Parts<N: Called, B: Below, S: Sys> {
    keepers: Pool<Keeper<N, B, S>>,
    turns: Pool<Turn<S>>,
    rests: Pool<Portions<Rest<N, B, S>, S>>,
}
impl<N: Called, B: Below, S: Sys> Parts<N, B, S> {
    pub const fn new() -> Self {
        Parts {
            keepers: Pool::new::<S>(),
            turns: Pool::new::<S>(),
            rests: Pool::new::<S>(),
        }
    }
}

/// What the tree below says of what has this name, if that is what it has there.
fn of_this<'a, N: Called>(here: &Here<N>, place: Option<&Place<'a, N>>) -> Option<&'a Attr> {
    let below = place.and_then(|place| place.below);
    below.filter(|it| it.file() == here.file).map(|it| &it.attr)
}

fn its_record(file: FileNr) -> FileNr {
    if wrong!(AllFilesHaveOneRecord) {
        FileNr(7)
    } else {
        file
    }
}

const ROOM: &str = "the room came before the hold";
const BELOW: &str = "what has no record was asked below";

impl<N: Called, B: Below, S: Sys> All<N, B, S> {
    fn share<K, V>(&self) -> Share<S> {
        let bytes = if wrong!(ANameCountsForNobody) {
            0
        } else {
            size_of::<(K, V)>()
        };
        Purse::also(&self.purse, bytes)
    }
    fn folders_share(&self) -> Share<S> {
        if wrong!(AFoldersRecordCountsForNobody) {
            return Purse::also(&self.purse, 0);
        }
        self.share::<FileNr, Folder<N, B, S>>()
    }
    fn is_below(&self, file: FileNr) -> bool {
        file < self.first.file
    }
    /// Has a file a name, and a folder too? Somebody may still keep it if not.
    fn is_there(&self, file: FileNr) -> bool {
        let has_a_name = if self.is_below(file) {
            self.gone.get(&file).is_none()
        } else {
            self.own.get(&file).is_some_and(|own| own.links > 0)
        };
        has_a_name || wrong!(AKeptFolderTakesAName) && self.kept.get(&its_record(file)).is_some()
    }
    /// What has no record here is the tree below's, and whoever asks has heard from that what it is.
    fn may_have_names(&self, file: FileNr) -> Result<(), FileEnd> {
        match self.own.get(&file).map(|own| own.kind) {
            Some(Kind::File | Kind::Link | Kind::Special) => Err(FileEnd::OtherKind),
            Some(Kind::Folder) | None => Ok(()),
        }
    }
    fn is_a_folder(&self, folder: FileNr) -> Result<(), ChangeEnd> {
        (self.may_have_names(folder)).map_err(|_| ChangeEnd::NoFolder)?;
        if self.is_there(folder) || wrong!(AGoneFolderTakesAName) {
            Ok(())
        } else {
            Err(ChangeEnd::FolderGone)
        }
    }
    /// What has this name. It doesn't ask whether the folder is there.
    fn named(&self, folder: FileNr, name: N::Asked<'_>, below: Option<Found>) -> Option<Here<N>> {
        let its = self.folders.get(&folder);
        match its.and_then(|its| its.names.find(|it| it.against(name))) {
            Some((name, one)) => match one.is {
                Is::There { entry, file, .. } => Some(Here {
                    folder,
                    name: Some(name.clone()),
                    entry,
                    file,
                }),
                Is::Gone => None,
            },
            None => below.map(|Found { entry, file }| Here {
                folder,
                name: None,
                entry,
                file,
            }),
        }
    }
    /// The same for a look-up: in a folder that has gone is nothing.
    fn found(
        &self,
        folder: FileNr,
        name: N::Asked<'_>,
        below: Option<Found>,
    ) -> Result<Option<Here<N>>, FileEnd> {
        self.may_have_names(folder)?;
        if !self.is_there(folder) && !wrong!(AGoneFolderIsLookedInto) {
            return Ok(None);
        }
        Ok(self.named(folder, name, below))
    }
    fn at(&self, place: &Place<'_, N>) -> Result<Here<N>, ChangeEnd> {
        let below = place.below.map(|it| Found {
            entry: it.entry,
            file: it.file(),
        });
        let here = self.named(place.folder, place.name, below);
        here.ok_or(ChangeEnd::Missing)
    }
    fn aimed(&self, what: &Aim<'_, N>) -> Result<Here<N>, ChangeEnd> {
        match what {
            Aim::Name(place) => {
                if !wrong!(ARemoveDoesntAskTheFolder) {
                    self.is_a_folder(place.folder)?
                }
                self.at(place)
            }
            Aim::Entry(entry, place) => {
                if let Some((folder, name)) = self.places.get(entry) {
                    let its = self.folders.get(folder).and_then(|its| its.names.get(name));
                    if let Some(Is::There { file, .. }) = its.map(|one| &one.is) {
                        return Ok(Here {
                            folder: *folder,
                            name: Some(name.clone()),
                            entry: *entry,
                            file: *file,
                        });
                    }
                }
                let place = place.as_ref().ok_or(ChangeEnd::Missing)?;
                // A folder takes its record along, and with it that the name has gone. So only the tree below would answer.
                if !self.is_there(place.folder) && !wrong!(AnEntryOutlivesItsFolder) {
                    return Err(ChangeEnd::Missing);
                }
                let here = self.at(place)?;
                if here.entry == *entry {
                    Ok(here)
                } else {
                    Err(ChangeEnd::Missing)
                }
            }
        }
    }
    /// The folder above one that has been removed, for somebody who keeps that. They have that one kept too.
    fn was_in(
        &self,
        at: &mut At<'_, TreeL>,
        (folder, has): (FileNr, Has),
    ) -> Result<Keeps<N, B, S>, FileEnd> {
        if has == Has::ItsNumber {
            return Err(FileEnd::Gone);
        }
        let known = self.kept.get(&its_record(folder));
        let rest = known.and_then(|known| known.rest.as_ref());
        let rest = rest.ok_or(FileEnd::Gone)?;
        let above = rest.0.with(at, |rest, _| rest.above.clone());
        let above = above.ok_or(FileEnd::Gone)?;
        // The hold that removed the folder has counted it.
        must(above.counted(), "whoever has gone keeps the folder above");
        Ok(above)
    }
    fn attr(&self, tree: TreeId, file: FileNr, below: Option<&Attr>, whose: Whose) -> Attr {
        match self.own.get(&file) {
            Some(own) => own.attr(FileId { tree, nr: file.0 }, whose),
            None => *must(below, BELOW),
        }
    }
    /// Whether somebody has the file's own bytes mapped. Nobody counts who has one of the tree below's pages.
    fn mapped(&self, file: FileNr) -> Mapped {
        let bytes = self.own.get(&file).and_then(|own| own.bytes.as_ref());
        bytes.map_or(Mapped::No, |bytes| bytes.mapped())
    }
    fn has_names(&self, below: &B, folder: FileNr) -> Result<HasNames, FileEnd> {
        let many = if self.is_below(folder) && !wrong!(NobodyCountsWhatTheImageHas) {
            below.count(folder)?
        } else {
            0
        };
        let (own, covered) =
            (self.folders.get(&folder)).map_or((0, 0), |its| (its.own, its.covered));
        Ok(if own > 0 || covered < many {
            HasNames::Yes
        } else {
            HasNames::No
        })
    }
    /// One more keeps it. Its record is there, or comes now.
    fn counts(
        &mut self,
        file: FileNr,
        keeper: &Keeper<N, B, S>,
        room: &mut Room<FileNr, Known<N, B, S>, S>,
    ) {
        self.has_a_record(file, room);
        self.one_more(file);
        keeper.file.store(file.0, Relaxed)
    }
    fn has_a_record(&mut self, file: FileNr, room: &mut Room<FileNr, Known<N, B, S>, S>) {
        if self.kept.get(&its_record(file)).is_none() {
            let known = Known {
                users: 0,
                notes: Notes::new(),
                turn: None,
                rest: None,
            };
            (self.kept).insert(must(room.take(), ROOM), its_record(file), known);
        }
    }
    fn known(&mut self, file: FileNr) -> &mut Known<N, B, S> {
        must(
            self.kept.get_mut(&its_record(file)),
            "somebody keeps it, and nobody finds its record",
        )
    }
    fn one_more(&mut self, file: FileNr) {
        let known = self.known(file);
        known.users = must(known.users.checked_add(1), "a file has too many users")
    }
    /// True if that was the last one.
    fn one_less(&mut self, file: FileNr) -> bool {
        let known = self.known(file);
        known.users = must(known.users.checked_sub(1), "each user counts once");
        known.users == 0
    }
    /// The layer's own record of a file. One that has none gets it, and is as below.
    fn own(
        &mut self,
        file: FileNr,
        room: &mut Room<FileNr, Own<B, S>, S>,
        below: Option<&Attr>,
    ) -> &mut Own<B, S> {
        if self.own.get(&file).is_none() {
            let own = Own::of(must(below, BELOW), self.share::<FileNr, Own<B, S>>());
            self.own.insert(must(room.take(), ROOM), file, own);
        }
        must(self.own.get_mut(&file), "it has one now")
    }
    fn folder(
        &mut self,
        nr: FileNr,
        room: &mut Room<FileNr, Folder<N, B, S>, S>,
    ) -> &mut Folder<N, B, S> {
        if self.folders.get(&nr).is_none() {
            let its = Folder::new(None, None, self.folders_share());
            self.folders.insert(must(room.take(), ROOM), nr, its);
        }
        must(self.folders.get_mut(&nr), "it has one now")
    }
    /// What becomes of the folder in which a name has come or gone.
    fn changes_in(
        &mut self,
        (folder, its): (FileNr, Option<&Attr>),
        room: &mut Room<FileNr, Own<B, S>, S>,
        links: impl FnOnce(u32) -> u32,
        stamp: NewTimes,
    ) {
        let own = self.own(folder, room, its);
        own.links = links(own.links);
        own.stamp(stamp)
    }
    /// Something new. The name is free, and the folder is there.
    fn adds(
        &mut self,
        place: &Place<'_, N>,
        new: &mut Needs<N, B, S>,
        (begins, whose): (&Begins, Whose),
        (found, old): (Found, &mut Replaced<N, S>),
    ) {
        let file = found.file;
        let share = self.share::<FileNr, Own<B, S>>();
        let own = Own::new((begins, new.bytes.take()), whose, share);
        (self.own).insert(must(new.own.take(), ROOM), file, own);
        if let Some(room) = new.folder.take() {
            let share = self.folders_share();
            let above = Some((place.folder, new.name.name.clone()));
            let its = Folder::new(above, new.rest.take(), share);
            self.folders.insert(room, file, its);
        }
        let more = u32::from(begins.kind == Kind::Folder);
        let stamp = begins.stamps.folder;
        self.gets_a_name(place, &mut new.name, found, (more, stamp), old);
        self.made = self.made.saturating_add(1)
    }
    /// A name for what has a record already. What had it has lost it before this, and the folder is there. That gets so many links more.
    ///
    /// Bare: as in [`Attr`].
    #[inline(never)]
    fn gets_a_name(
        &mut self,
        place: &Place<'_, N>,
        new: &mut ForAName<N, B, S>,
        found: Found,
        (more, stamp): (u32, NewTimes),
        old: &mut Replaced<N, S>,
    ) {
        let its_place = (place.folder, new.name.clone());
        match self.places.get_mut(&found.entry) {
            Some(place) => old._place = Some(replace(place, its_place)),
            None => {
                let room = must(new.place.take(), ROOM);
                self.places.insert(room, found.entry, its_place);
            }
        }
        self.leads_to((place.folder, place.below.is_some()), new, found, old);
        let links = |links: u32| links.saturating_add(more);
        let its = (place.folder, place.its);
        self.changes_in(its, &mut new.its_room.own, links, stamp)
    }
    /// The name itself. **One that is there keeps its place in the list, and one that was gone, or is new, comes to the end.** The tree below may have it here, and
    /// then nobody has touched it if there is no record of it.
    #[inline(never)]
    fn leads_to(
        &mut self,
        (folder, is_below): (FileNr, bool),
        new: &mut ForAName<N, B, S>,
        Found { entry, file }: Found,
        old: &mut Replaced<N, S>,
    ) {
        let share = self.share::<N, Entry<S>>();
        let its_share = if wrong!(ASecondNameCountsNothing) {
            Purse::also(&self.purse, 0)
        } else {
            self.share::<(Mark, N), (EntryNr, Named<N>)>()
        };
        let its = self.folder(folder, &mut new.its_room.folder);
        let (is_there, place) = match its.names.get(&new.name).map(|one| &one.is) {
            Some(Is::There { place, .. }) => (true, Some(*place)),
            Some(Is::Gone) if wrong!(ANameThatWasGoneGetsItsOldPlace) => {
                (false, Some(InTheList::AsBelow))
            }
            Some(Is::Gone) => (false, None),
            None => (false, is_below.then_some(InTheList::AsBelow)),
        };
        if !is_there {
            its.own = its.own.saturating_add(1)
        }
        let place = match place.filter(|_| !wrong!(ATakenNameGetsANewPlace)) {
            Some(place) => place,
            None => {
                let mark = its.next;
                its.next = behind(mark);
                (its.list).insert(must(new.list.take(), ROOM), mark, new.name.clone());
                InTheList::At(mark)
            }
        };
        let is = Is::There {
            entry,
            file,
            place,
            _share: its_share,
        };
        match its.names.get_mut(&new.name) {
            // The record of what was there, or that it was gone, is this one's now.
            Some(one) => old._is = Some(replace(&mut one.is, is)),
            None => {
                let covers = is_below && !wrong!(ATakenNameCoversNothing);
                its.covered = its.covered.saturating_add(covers.into());
                let one = Entry {
                    is,
                    covers,
                    _share: share,
                };
                (its.names).insert(must(new.names.take(), ROOM), new.name.clone(), one);
            }
        }
    }
    /// An entry goes for good. One of the tree below needs `rooms`.
    fn forgets(
        &mut self,
        at: &mut At<'_, TreeL>,
        here: Here<N>,
        (its, below): (Option<&Attr>, Option<&Attr>),
        rooms: &mut Option<&mut Rooms<N, B, S>>,
        stamps: Stamps,
    ) -> Out<N, B, S> {
        let mut out = Out::nothing();
        out._place = self.places.take(&here.entry);
        let (folder, file) = (here.folder, here.file);
        self.leaves_its_place((folder, here.name), rooms, &mut out);
        let kind = self.loses_its_entry(at, (file, folder), below, rooms, (stamps.node, &mut out));
        let less = u32::from(kind == Kind::Folder);
        let links = |links: u32| links.saturating_sub(less);
        let mut none = None;
        let room = match rooms {
            Some(rooms) => &mut rooms.its_room.own,
            None => &mut none,
        };
        self.changes_in((folder, its), room, links, stamps.folder);
        out
    }
    /// A folder has this name no more. If the tree below has it there, "gone" stays.
    fn leaves_its_place(
        &mut self,
        (folder, name): (FileNr, Option<N>),
        rooms: &mut Option<&mut Rooms<N, B, S>>,
        out: &mut Out<N, B, S>,
    ) {
        match name {
            Some(name) => {
                let its = must(self.folders.get_mut(&folder), "it has the entry");
                its.own = its.own.saturating_sub(1);
                let one = must(its.names.get_mut(&name), "it was found there");
                if let Is::There {
                    place: InTheList::At(mark),
                    ..
                } = one.is
                {
                    out._listed = its.list.take(&mark)
                }
                if one.covers {
                    out._was = Some(replace(&mut one.is, Is::Gone));
                    if wrong!(AGoneNameCountsTwice) {
                        its.covered = its.covered.saturating_add(1)
                    }
                } else {
                    out._name = its.names.take(&name)
                }
            }
            None => {
                let rooms = must(rooms.as_mut(), ROOM);
                let room = must(rooms.names.take(), ROOM);
                let share = self.share::<N, Entry<S>>();
                let its = self.folder(folder, &mut rooms.its_room.folder);
                its.covered = its.covered.saturating_add(1);
                let one = Entry {
                    is: Is::Gone,
                    covers: true,
                    _share: share,
                };
                its.names.insert(room, rooms.name.clone(), one);
            }
        }
    }
    /// A file, or a folder, loses the name that it had in `folder`.
    fn loses_its_entry(
        &mut self,
        at: &mut At<'_, TreeL>,
        (file, folder): (FileNr, FileNr),
        below: Option<&Attr>,
        rooms: &mut Option<&mut Rooms<N, B, S>>,
        (stamp, out): (NewTimes, &mut Out<N, B, S>),
    ) -> Kind {
        let (kind, is_last) = self.loses_a_name(file, below, rooms, (stamp, out));
        if kind == Kind::Folder {
            let rest = rooms.as_mut().and_then(|rooms| rooms.rest.take());
            self.leaves(at, (file, folder), rest, out)
        }
        if is_last || wrong!(ALostNameIsALostFile) {
            self.lost = self.lost.saturating_add(1)
        }
        kind
    }
    /// What becomes of a file with that. True if it was its last name.
    fn loses_a_name(
        &mut self,
        file: FileNr,
        below: Option<&Attr>,
        rooms: &mut Option<&mut Rooms<N, B, S>>,
        (stamp, out): (NewTimes, &mut Out<N, B, S>),
    ) -> (Kind, bool) {
        let is_kept = self.kept.get(&its_record(file)).is_some();
        let has_others = below.is_some_and(|it| it.kind != Kind::Folder && it.links > 1);
        let (kind, links) = if self.own.get(&file).is_some() || is_kept || has_others {
            let mut none = None;
            let room = match rooms {
                Some(rooms) => &mut rooms.own,
                None => &mut none,
            };
            let own = self.own(file, room, below);
            own.loses_a_name();
            own.stamp(stamp);
            (own.kind, own.links)
        } else {
            (must(below, BELOW).kind, 0)
        };
        if links > 0 {
            return (kind, false);
        }
        if self.is_below(file) && !wrong!(OnlyTheNameIsGone) {
            // By a name of the layer's own nobody brings any, so it waits here.
            let waits = (self.own.get_mut(&file)).and_then(|own| own.gone.take());
            let gone = waits.or_else(|| rooms.as_mut()?.gone.take());
            let share = if wrong!(WhatHasGoneCountsForNobody) {
                Purse::also(&self.purse, 0)
            } else {
                self.share::<FileNr, Share<S>>()
            };
            out._gone = self.gone.insert(must(gone, ROOM), file, share)
        }
        if !is_kept {
            out._own = self.own.take(&file)
        }
        (kind, true)
    }
    /// What a folder leaves. Whoever keeps it also keeps the folder above.
    fn leaves(
        &mut self,
        at: &mut At<'_, TreeL>,
        (file, above): (FileNr, FileNr),
        room: Option<ItsRest<N, B, S>>,
        out: &mut Out<N, B, S>,
    ) {
        let mut folder = self.folders.remove(&file);
        let its = folder.as_mut().and_then(|folder| folder.rest.take());
        let rest = must(its.or(room), ROOM);
        let is_kept = self.kept.get(&its_record(file)).is_some();
        rest.0.with(at, |its, _| {
            if wrong!(AGoneFolderEndsInOneStep) {
                out._folder = folder
            } else {
                its.folder = folder
            }
            if let Some(keeper) = &its.above
                && is_kept
                && !wrong!(AKeptFolderForgetsItsPlace)
            {
                self.counts(above, keeper, &mut its.room)
            }
        });
        if is_kept {
            self.known(file).rest = Some(rest)
        } else {
            out.rest = Some(rest)
        }
    }
}

/// The names of one layer, and who keeps which file.
pub struct Over<N: Called, B: Below, S: Sys> {
    id: TreeId,
    below: B,
    /// "A folder moves." Whoever has this is the only one who gives a folder another one above it.
    moves: Mutex<(), NameL, S>,
    all: Locked<All<N, B, S>, TreeL, S>,
    parts: &'static Parts<N, B, S>,
    /// All that the layer has counts here.
    purse: Ref<Purse<S>>,
    few: Few,
}
impl<N: Called, B: Below, S: Sys> Over<N, B, S> {
    pub fn new(
        id: TreeId,
        below: B,
        parts: &'static Parts<N, B, S>,
        purse: Ref<Purse<S>>,
        few: Few,
    ) -> Self {
        let first = below.free_numbers();
        let all = All {
            purse: purse.clone(),
            kept: Map::new(),
            own: Map::new(),
            gone: Map::new(),
            folders: Map::new(),
            places: Map::new(),
            first,
            next: first,
            made: 0,
            lost: 0,
        };
        Over {
            id,
            below,
            moves: Mutex::new(()),
            all: Locked::new(all),
            parts,
            purse,
            few,
        }
    }
    /// What counts for a name, also for one more of the same file. Its own bytes count beside that.
    ///
    /// Bare: bytes.
    pub const A_NAME: usize =
        size_of::<(N, Entry<S>)>() + size_of::<((Mark, N), (EntryNr, Named<N>))>();
    /// What counts for a new file, for one that is a folder, for a name that the tree below has and that has gone, and for a removal that may come later. The
    /// names' own bytes count beside that.
    ///
    /// Bare: bytes.
    pub const SIZES: [usize; 4] = {
        let entry = size_of::<(N, Entry<S>)>();
        let file = Self::A_NAME + size_of::<(FileNr, Own<B, S>)>();
        let [keeper, record] = Keeper::<N, B, S>::SIZES;
        let folder = file + size_of::<(FileNr, Folder<N, B, S>)>() + keeper + record;
        let gone = entry + size_of::<(FileNr, Share<S>)>();
        [file, folder, gone, size_of::<Removal<N, B, S>>()]
    };
    pub fn below(&self) -> &B {
        &self.below
    }
    /// Bare: so many bytes, of something of the layer's.
    fn share(&self, bytes: usize) -> Share<S> {
        Purse::also(&self.purse, bytes)
    }
    #[inline(never)]
    fn folder_room<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        its: Option<&Attr>,
    ) -> Result<FolderRoom<N, B, S>, TakeError> {
        let mut room = FolderRoom {
            folder: None,
            own: None,
        };
        // The layer's own have both already.
        if its.is_some() {
            room.folder = Some(Vacant::new(at)?);
            room.own = Some(Vacant::new(at)?)
        }
        Ok(room)
    }
    /// It keeps nothing until a hold has counted it.
    #[inline(never)]
    fn keeper<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        folder: Option<FileNr>,
    ) -> Result<Keeps<N, B, S>, TakeError> {
        let [theirs, record] = Keeper::<N, B, S>::SIZES;
        let bytes = if wrong!(ARecordCountsForNobody) {
            theirs
        } else {
            theirs.saturating_add(record)
        };
        let bytes = if wrong!(AnOpenFileCountsForNobody) {
            0
        } else {
            bytes
        };
        let keeper = Keeper {
            of: this.clone(),
            file: S::U64::new(0),
            folder,
            later: Locked::new(Later(Array::new())),
            _share: this.share(bytes),
        };
        Ref::new(at, &this.parts.keepers, keeper)
    }
    #[inline(never)]
    fn rest<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
    ) -> Result<ItsRest<N, B, S>, TakeError> {
        let rest = ItsNames {
            above: Some(Self::keeper(this, at, None)?),
            room: Some(Vacant::new(at)?),
            folder: None,
            few: this.few.ends,
        };
        Ref::new(
            at,
            &this.parts.rests,
            Portions::new(Rest(Locked::new(rest))),
        )
    }

    /// What has this name. **From that hold on they keep it.** So whoever has found a file can open it, whatever becomes of its name meanwhile, and nobody has to
    /// look twice. `below` is what the tree below has there. In a folder that has gone is nothing.
    pub fn find<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        folder: FileNr,
        name: N::Asked<'_>,
        below: Option<Found>,
    ) -> Result<Option<Kept<N, B, S>>, FileEnd> {
        let mut rooms = Self::rooms_to_find(this, at, folder)?;
        let found = this.looks_up(at, (folder, name, below), &mut rooms)?;
        Ok(found.map(|found| (found.entry, rooms.keeper)))
    }
    /// What [`looks_up`](Self::looks_up) needs. What it doesn't use goes after the hold.
    pub fn rooms_to_find<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        folder: FileNr,
    ) -> Result<ToFind<N, B, S>, TakeError> {
        let keeper = Self::keeper(this, at, Some(folder))?;
        let room = Some(Vacant::new(at)?);
        Ok(ToFind { keeper, room })
    }
    /// One hold: whoever finds something keeps it from there on. Its room on the stack is its own, because [`find`](Self::find) waits for memory before it.
    #[inline(never)]
    pub fn looks_up<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (folder, name, below): (FileNr, N::Asked<'_>, Option<Found>),
        rooms: &mut ToFind<N, B, S>,
    ) -> Result<Option<Found>, FileEnd> {
        #[cfg(carrick_planted)]
        if wrong!(AFoundFileIsKeptInALaterHold) {
            return self.finds_in_two_holds(at, (folder, name, below), rooms);
        }
        self.all.with(at, |all, _| {
            let here = all.found(folder, name, below)?;
            Ok(here.map(|here| {
                all.counts(here.file, &rooms.keeper, &mut rooms.room);
                if wrong!(ALookUpLeavesARecord) {
                    all.one_more(here.file)
                }
                Found {
                    entry: here.entry,
                    file: here.file,
                }
            }))
        })
    }
    #[cfg(carrick_planted)]
    fn finds_in_two_holds<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (folder, name, below): (FileNr, N::Asked<'_>, Option<Found>),
        rooms: &mut ToFind<N, B, S>,
    ) -> Result<Option<Found>, FileEnd> {
        let here = (self.all).with(at, |all, _| all.found(folder, name, below))?;
        let Some(here) = here else {
            return Ok(None);
        };
        self.all.with(at, |all, _| {
            if !all.is_there(here.file) {
                return Err(FileEnd::Gone);
            }
            all.counts(here.file, &rooms.keeper, &mut rooms.room);
            Ok(())
        })?;
        Ok(Some(Found {
            entry: here.entry,
            file: here.file,
        }))
    }
    /// What is known of a file. `below` is what the tree below says.
    pub fn attr<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (file, has): (FileNr, Has),
        below: Option<&Attr>,
        whose: Whose,
    ) -> Result<Attr, FileEnd> {
        self.all.with(at, |all, _| {
            if has == Has::ItsNumber && !all.is_there(file) {
                return Err(FileEnd::Gone);
            }
            Ok(all.attr(self.id, file, below, whose))
        })
    }
    pub fn is_there<H: Level>(&self, at: &mut At<'_, H>, file: FileNr) -> Result<(), FileEnd> {
        let is_there = self.all.with(at, |all, _| all.is_there(file));
        if is_there { Ok(()) } else { Err(FileEnd::Gone) }
    }
    /// Bare: how many files there are more than below, and how many of those have gone.
    pub fn files<H: Level>(&self, at: &mut At<'_, H>) -> (u64, u64) {
        self.all.with(at, |all, _| (all.made, all.lost))
    }

    /// What a look sees of an entry, or of a file by itself.
    #[inline(never)]
    fn sees(
        &self,
        all: &All<N, B, S>,
        (file, entry): (FileNr, Option<(EntryNr, Option<N>)>),
        below: Option<&Attr>,
        folder: Option<(FileNr, Option<&Attr>)>,
        whose: Whose,
    ) -> Result<Sees<N>, FileEnd> {
        let attr = all.attr(self.id, file, below, whose);
        let mut folder = folder.map(|(nr, its)| all.attr(self.id, nr, its, whose));
        if let Some(folder) = &mut folder
            && wrong!(ALookSeesTheImagesFolder)
        {
            folder.id.tree = TreeId::new(1)
        }
        let (entry, name) = entry.unzip();
        Ok(Sees {
            folder: folder.filter(|_| !wrong!(ALookSeesNoFolder)),
            entry,
            name: name.flatten(),
            names: match attr.kind {
                Kind::Folder => all.has_names(&self.below, file)?,
                Kind::File | Kind::Link | Kind::Special => HasNames::No,
            },
            mapped: all.mapped(file),
            attr,
        })
    }
    fn sees_here(
        &self,
        all: &All<N, B, S>,
        here: &Here<N>,
        place: Option<&Place<'_, N>>,
        whose: Whose,
    ) -> Result<Sees<N>, FileEnd> {
        let below = of_this(here, place);
        let its = place.and_then(|place| place.its);
        self.sees(
            all,
            (here.file, Some((here.entry, here.name.clone()))),
            below,
            Some((here.folder, its)),
            whose,
        )
    }
    fn shows(
        &self,
        at: &mut At<'_, TreeL>,
        sees: &Sees<N>,
        notes: &mut Notes,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let seen = Seen {
            folder: sees.folder.as_ref(),
            node: Some(sees.node(&self.below, notes)),
            new: None,
        };
        Ok(look(at, seen)?)
    }
    fn finds(
        &self,
        all: &All<N, B, S>,
        what: &Wants<'_, N>,
        whose: Whose,
    ) -> Result<Sees<N>, ChangeEnd> {
        match what {
            Wants::Name(place) => self.finds_by_name(all, place, whose),
            Wants::Looked(file, below) => Ok(self.finds_by_number(all, (*file, *below), whose)?),
        }
    }
    #[inline(never)]
    fn finds_by_name(
        &self,
        all: &All<N, B, S>,
        place: &Place<'_, N>,
        whose: Whose,
    ) -> Result<Sees<N>, ChangeEnd> {
        all.is_a_folder(place.folder)?;
        let here = match all.at(place) {
            Err(ChangeEnd::Missing) if wrong!(AMissingNameIsReadOnly) => {
                return Err(ChangeEnd::ReadOnly);
            }
            here => here?,
        };
        Ok(self.sees_here(all, &here, Some(place), whose)?)
    }
    #[inline(never)]
    fn finds_by_number(
        &self,
        all: &All<N, B, S>,
        (file, below): (FileNr, Option<&Attr>),
        whose: Whose,
    ) -> Result<Sees<N>, FileEnd> {
        let has_a_name =
            all.is_there(file) || wrong!(ANamelessFileIsFound) && all.own.get(&file).is_some();
        if !has_a_name {
            return Err(FileEnd::Gone);
        }
        self.sees(all, (file, None), below, None, whose)
    }
    /// From now on somebody keeps the file. **The record, its user and the note come in one hold.** If the look says no, whoever asked lets go again.
    pub fn ask<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        what: &Wants<'_, N>,
        whose: Whose,
        look: &mut Look<'_>,
    ) -> Result<(EntryNr, Keeps<N, B, S>), ChangeEnd> {
        let folder = match what {
            Wants::Name(place) => Some(place.folder),
            Wants::Looked(..) => None,
        };
        let keeper = Self::keeper(this, at, folder)?;
        // What isn't used goes back after the hold.
        let mut room = Some(Vacant::new(at)?);
        #[cfg(carrick_planted)]
        if wrong!(TheUserCountsInALaterHold) || wrong!(TheNoteComesInALaterHold) {
            return this.asks_in_two_holds(at, what, whose, ToFind { keeper, room }, look);
        }
        let entry = this.all.with(at, |all, at| {
            let sees = this.finds(all, what, whose)?;
            all.counts(sees.file(), &keeper, &mut room);
            this.shows(at, &sees, &mut all.known(sees.file()).notes, look)?;
            Ok::<_, ChangeEnd>(sees.entry)
        })?;
        Ok((entry.unwrap_or(NO_ENTRY), keeper))
    }
    #[cfg(carrick_planted)]
    fn asks_in_two_holds<H: Level>(
        &self,
        at: &mut At<'_, H>,
        what: &Wants<'_, N>,
        whose: Whose,
        ToFind { keeper, mut room }: ToFind<N, B, S>,
        look: &mut Look<'_>,
    ) -> Result<(EntryNr, Keeps<N, B, S>), ChangeEnd> {
        let mut notes = Notes::new();
        let sees = self.all.with(at, |all, at| {
            let sees = self.finds(all, what, whose)?;
            let file = sees.file();
            if wrong!(TheNoteComesInALaterHold) {
                all.counts(file, &keeper, &mut room);
                notes = core::mem::take(&mut all.known(file).notes)
            } else {
                all.has_a_record(file, &mut room);
                self.shows(at, &sees, &mut all.known(file).notes, look)?
            }
            Ok::<_, ChangeEnd>(sees)
        })?;
        let file = sees.file();
        if wrong!(TheNoteComesInALaterHold) {
            let alone = Locked::<_, TreeL, S>::new(Later::<N, B, S>(Array::new()));
            alone.with(at, |_, at| self.shows(at, &sees, &mut notes, look))?;
            let _before = self.all.with(at, |all, _| {
                core::mem::replace(&mut all.known(file).notes, notes)
            });
        } else {
            self.all.with(at, |all, _| {
                all.one_more(file);
                keeper.file.store(file.0, Relaxed)
            })
        }
        Ok((sees.entry.unwrap_or(NO_ENTRY), keeper))
    }
    /// The same for what somebody keeps already. `aim` is the entry by which they opened it, and the look sees it as long as it's there.
    pub fn ask_open<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (file, below): (FileNr, Option<&Attr>),
        aim: &Aim<'_, N>,
        whose: Whose,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        self.all.with(at, |all, at| {
            let entry = all.aimed(aim).ok().map(|here| (here.entry, here.name));
            let sees = self.sees(all, (file, entry), below, None, whose)?;
            if wrong!(AnOpenFileShowsNoNotes) {
                return self.shows(at, &sees, &mut Notes::new(), look);
            }
            self.shows(at, &sees, &mut all.known(file).notes, look)
        })
    }
    /// Changes what is known of a file that somebody keeps, also if it has no name any more. It copies no bytes: the file gets a record here, and that says
    /// all but the bytes. The look makes the new attributes from those that it sees.
    pub fn change<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        (file, below): (FileNr, Option<&Attr>),
        aim: &Aim<'_, N>,
        whose: Whose,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        let mut room = Some(Vacant::new(at)?);
        self.all.with(at, |all, at| {
            if wrong!(ARefusedChangeLeavesARecord) {
                all.own(file, &mut room, below);
            }
            let change = self.looked_at(all, at, (file, below), aim, whose, look)?;
            if wrong!(AChangeMakesAnotherRecord) {
                all.known(file).notes = Notes::new()
            }
            let own = all.own(file, &mut room, below);
            own.runnable = change.runnable.unwrap_or(own.runnable);
            let owner = own.owner(whose);
            *owner = change.owner.unwrap_or(*owner);
            if wrong!(AChangeIsForBothPersonalities) {
                own.owners = [*owner; 2]
            }
            own.stamp(change.times);
            Ok(())
        })
    }
    /// What a look at a change says.
    #[inline(never)]
    fn looked_at(
        &self,
        all: &mut All<N, B, S>,
        at: &mut At<'_, TreeL>,
        (file, below): (FileNr, Option<&Attr>),
        aim: &Aim<'_, N>,
        whose: Whose,
        look: &mut LookAtChange<'_>,
    ) -> Result<Change, ChangeEnd> {
        let here = all.aimed(aim).ok();
        let here = here.filter(|_| !wrong!(AChangeHearsOfNoEntry));
        let entry = here.map(|here| (here.entry, here.name));
        let sees = self.sees(all, (file, entry), below, None, whose)?;
        let seen = Seen {
            folder: None,
            node: Some(sees.node(&self.below, &mut all.known(file).notes)),
            new: None,
        };
        Ok(look(at, seen)?)
    }
    fn loses<H: Level>(&self, at: &mut At<'_, H>, file: FileNr) {
        if wrong!(TheLastUserTakesTwoHolds) {
            if self.all.with(at, |all, _| all.one_less(file)) {
                let _gone = self.all.with(at, |all, _| all.kept.take(&its_record(file)));
            }
            return;
        }
        // All of it ends after the hold.
        let (known, _own) = self.all.with(at, |all, _| {
            if !all.one_less(file) {
                return (None, None);
            }
            let has_a_name = all.is_there(file) && !wrong!(TheLastUserTakesTheBytesAlong);
            let own = if has_a_name {
                None
            } else {
                all.own.take(&file)
            };
            (all.kept.take(&its_record(file)), own)
        });
        if let Some((
            _room,
            Known {
                rest: Some(rest), ..
            },
        )) = known
        {
            Portions::ends_later(rest)
        }
    }

    /// Opens what has the name, or makes something that has it. One hold decides.
    #[inline(never)]
    pub fn make<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        place: &Place<'_, N>,
        (name, new, whose): (N, (&mut Begins, Option<B::Bytes>), Whose),
        look: &mut Look<'_>,
    ) -> Result<MadeHere<N, B, S>, ChangeEnd> {
        let keeper = Self::keeper(this, at, Some(place.folder))?;
        let mut known = Some(Vacant::new(at)?);
        let (new, bytes) = new;
        let mut needs = Self::needs(this, at, place, (name, new.kind))?;
        needs.bytes = bytes;
        let mut old = Replaced::nothing();
        let (was, entry) = this.all.with(at, |all, at| {
            all.is_a_folder(place.folder)?;
            match all.at(place) {
                Ok(here) => {
                    let sees = this.sees_here(all, &here, Some(place), whose)?;
                    all.counts(here.file, &keeper, &mut known);
                    this.shows(at, &sees, &mut all.known(here.file).notes, look)?;
                    return Ok::<_, ChangeEnd>((Was::There, here.entry));
                }
                Err(ChangeEnd::Missing) => {}
                Err(why) => return Err(why),
            }
            let mut free = all.next;
            if wrong!(AFolderMadeAgainIsTheOldOne)
                && let Some(old) = place.below.filter(|it| it.attr.kind == Kind::Folder)
            {
                free.file = old.file();
                all.gone.remove(&free.file);
            }
            // After a no too, nobody else gets the file's number.
            all.next.file = all.next.file.next();
            this.shows_free(all, at, place, (free, &mut new.owner), whose, look)?;
            all.next.entry = EntryNr(free.entry.0.wrapping_add(1));
            all.adds(place, &mut needs, (new, whose), (free, &mut old));
            all.counts(free.file, &keeper, &mut known);
            Ok((Was::Made, free.entry))
        })?;
        Ok((was, entry, keeper))
    }
    #[inline(never)]
    fn shows_free(
        &self,
        all: &All<N, B, S>,
        at: &mut At<'_, TreeL>,
        place: &Place<'_, N>,
        (Found { entry, file }, owner): (Found, &mut OwnerBytes),
        whose: Whose,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let folder = all.attr(self.id, place.folder, place.its, whose);
        let file = FileId {
            tree: self.id,
            nr: file.0,
        };
        let mut before = *owner;
        let owner = if wrong!(ALookOverALayerDecidesForNobody) {
            &mut before
        } else {
            owner
        };
        let seen = Seen {
            folder: Some(&folder),
            node: None,
            new: Some(SeenNew { file, entry, owner }),
        };
        Ok(look(at, seen)?)
    }
    #[inline(never)]
    fn for_a_name<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        place: &Place<'_, N>,
        name: N,
    ) -> Result<ForAName<N, B, S>, TakeError> {
        Ok(ForAName {
            name,
            names: Some(Vacant::new(at)?),
            list: Some(Vacant::new(at)?),
            place: Some(Vacant::new(at)?),
            its_room: self.folder_room(at, place.its)?,
        })
    }
    /// One more name for a file that somebody keeps. A folder gets none, and neither does what has lost its last one. It copies no bytes.
    #[inline(never)]
    pub fn link<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        place: &Place<'_, N>,
        (file, below): (FileNr, Option<&Attr>),
        (name, stamps, whose): (N, Stamps, Whose),
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let mut needs = self.for_a_name(at, place, name)?;
        // What isn't used goes back after the hold.
        let mut own = Some(Vacant::new(at)?);
        let mut gone = Some(Vacant::new(at)?);
        let mut old = Replaced::nothing();
        self.all.with(at, |all, at| {
            self.may_link(all, at, place, (file, below), whose, look)?;
            let entry = all.next.entry;
            all.next.entry = EntryNr(entry.0.wrapping_add(1));
            let is_below = all.is_below(file);
            let own = all.own(file, &mut own, below);
            if !wrong!(ASecondNameIsNoLink) {
                own.links = own.links.saturating_add(1)
            }
            own.stamp(stamps.node);
            if is_below && own.gone.is_none() && !wrong!(ASecondNameBringsNoRoom) {
                own.gone = gone.take()
            }
            let found = Found { entry, file };
            all.gets_a_name(place, &mut needs, found, (0, stamps.folder), &mut old);
            Ok(())
        })
    }
    #[inline(never)]
    fn may_link(
        &self,
        all: &mut All<N, B, S>,
        at: &mut At<'_, TreeL>,
        place: &Place<'_, N>,
        (file, below): (FileNr, Option<&Attr>),
        whose: Whose,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        all.is_a_folder(place.folder)?;
        match all.at(place) {
            Ok(_) => return Err(ChangeEnd::Taken),
            Err(ChangeEnd::Missing) => {}
            Err(why) => return Err(why),
        }
        let sees = self.sees(all, (file, None), below, None, whose)?;
        if sees.attr.kind == Kind::Folder {
            return Err(ChangeEnd::NotThisKind);
        }
        if !all.is_there(file) && !wrong!(WhatHasGoneGetsAName) {
            return Err(ChangeEnd::Missing);
        }
        let to = all.attr(self.id, place.folder, place.its, whose);
        let seen = SeenMove {
            from: None,
            to: &to,
            node: sees.node(&self.below, &mut all.known(file).notes),
            there: None,
        };
        Ok(look(at, seen)?)
    }
    #[inline(never)]
    fn needs<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        place: &Place<'_, N>,
        (name, kind): (N, Kind),
    ) -> Result<Needs<N, B, S>, TakeError> {
        let mut needs = Needs {
            name: this.for_a_name(at, place, name)?,
            own: Some(Vacant::new(at)?),
            folder: None,
            rest: None,
            bytes: None,
        };
        if kind == Kind::Folder {
            needs.folder = Some(Vacant::new(at)?);
            needs.rest = Some(Self::rest(this, at)?)
        }
        Ok(needs)
    }
    /// Each comes straight to where it stays. Whoever asks for memory may wait, and on the stack there is little room below that (#6012).
    #[inline(never)]
    fn rooms<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        rooms: &mut Rooms<N, B, S>,
        (its, below): (&Attr, &Before),
    ) -> Result<(), TakeError> {
        rooms.names = Some(Vacant::new(at)?);
        rooms.gone = Some(Vacant::new(at)?);
        rooms.own = Some(Vacant::new(at)?);
        if below.attr.kind == Kind::Folder {
            rooms.rest = Some(Self::rest(this, at)?)
        }
        rooms.its_room = this.folder_room(at, Some(its))?;
        Ok(())
    }
    /// It has no room yet. Its own stack frame has gone before anybody asks for some.
    #[inline(never)]
    fn without_rooms(
        &self,
        needs: &mut Removals<N, B, S>,
        folder: FileNr,
        (its, below): (&Attr, &Before),
        name: N,
    ) {
        let removal = Removal {
            folder,
            its: *its,
            below: *below,
            rooms: Rooms {
                name,
                names: None,
                gone: None,
                own: None,
                folder: None,
                rest: None,
                its_room: FolderRoom {
                    folder: None,
                    own: None,
                },
            },
            _share: self.share(if wrong!(ALaterRemovalCountsForNobody) {
                0
            } else {
                size_of::<Removal<N, B, S>>()
            }),
        };
        must(needs.push(removal).ok(), ROOM)
    }
    /// All that the removal of a name needs, also if that comes [later](Keeper::removes_later). Nothing for one of the layer's own.
    #[inline(never)]
    pub fn removal<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        place: &Place<'_, N>,
        name: N,
    ) -> Result<Removals<N, B, S>, TakeError> {
        let mut needs = Array::new();
        if let (Some(its), Some(below)) = (place.its, place.below) {
            needs.reserve(at, 1)?;
            this.without_rooms(&mut needs, place.folder, (its, below), name);
            let removal = must(needs.first_mut(), "it's there now");
            Self::rooms(this, at, &mut removal.rooms, (its, below))?
        }
        Ok(needs)
    }
    /// A name goes. A folder has to be empty.
    #[inline(never)]
    pub fn remove<H: Level>(
        &self,
        at: &mut At<'_, H>,
        what: &Aim<'_, N>,
        mut rooms: Option<&mut Rooms<N, B, S>>,
        (stamps, whose): (Stamps, Whose),
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let place = match what {
            Aim::Name(place) | Aim::Entry(_, Some(place)) => Some(place),
            Aim::Entry(_, None) => None,
        };
        let mut before = None;
        if wrong!(ItWasEmptyBefore) {
            let here =
                (self.all).with(at, |all, at| self.goes(all, at, (what, place), whose, look));
            before = Some(here?)
        }
        let its = place.and_then(|place| place.its);
        let mut out = self.all.with(at, |all, at| {
            let here = match before.take() {
                Some(here) => here,
                None => self.goes(all, at, (what, place), whose, look)?,
            };
            let below = of_this(&here, place);
            Ok::<_, ChangeEnd>(all.forgets(at, here, (its, below), &mut rooms, stamps))
        })?;
        if let Some(rest) = out.rest.take() {
            Portions::ends_later(rest)
        }
        Ok(())
    }
    /// The entry that is meant, if it may go.
    #[inline(never)]
    fn goes(
        &self,
        all: &mut All<N, B, S>,
        at: &mut At<'_, TreeL>,
        (what, place): (&Aim<'_, N>, Option<&Place<'_, N>>),
        whose: Whose,
        look: &mut Look<'_>,
    ) -> Result<Here<N>, ChangeEnd> {
        let here = all.aimed(what)?;
        let sees = self.sees_here(all, &here, place, whose)?;
        // If nobody keeps it, there are none, and what the look leaves goes with the name.
        let mut none = Notes::new();
        let notes = match all.kept.get_mut(&its_record(here.file)) {
            Some(known) => &mut known.notes,
            None => &mut none,
        };
        self.shows(at, &sees, notes, look)?;
        if sees.names == HasNames::Yes {
            return Err(ChangeEnd::NotEmpty);
        }
        Ok(here)
    }
    /// The same at a drain point. Whoever keeps the file has [brought](Keeper::removes_later) all that it needs.
    pub fn removes_now<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (entry, keeper): (EntryNr, &Keeper<N, B, S>),
        stamps: (Stamps, Whose),
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let mut needs = (keeper.later).with(at, |later, _| core::mem::take(&mut later.0));
        let Some(removal) = needs.first_mut() else {
            return self.remove(at, &Aim::Entry(entry, None), None, stamps, look);
        };
        let name = removal.rooms.name.clone();
        let place = Place {
            folder: removal.folder,
            its: Some(&removal.its),
            name: name.asked(),
            below: Some(&removal.below),
        };
        let what = Aim::Entry(entry, Some(place));
        self.remove(at, &what, Some(&mut removal.rooms), stamps, look)
    }

    /// What the list shows where the tree below has this name. `None` if it has gone, or is further on by now.
    pub fn lists_below<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (folder, name): (FileNr, N::Asked<'_>),
        below: FileNr,
        whose: Whose,
    ) -> Result<Option<ListsBelow>, FileEnd> {
        self.all.with(at, |all, _| {
            if !all.is_there(folder) && !wrong!(AListDoesntAskTheFolder) {
                return Err(FileEnd::Gone);
            }
            let its = all.folders.get(&folder);
            let one = its.and_then(|its| its.names.find(|it| it.against(name)));
            let file = match one.map(|(_, one)| &one.is) {
                None => below,
                Some(Is::There {
                    place: InTheList::AsBelow,
                    file,
                    ..
                }) => *file,
                Some(Is::There { .. } | Is::Gone) => return Ok(None),
            };
            let its = all.own.get(&file).map(|own| {
                let attr = own.attr(
                    FileId {
                        tree: self.id,
                        nr: file.0,
                    },
                    whose,
                );
                (attr.kind, attr.owner)
            });
            Ok(Some(ListsBelow { file, its }))
        })
    }
    /// The next few of the layer's own names behind a mark, and where to go on. `None` at the end.
    pub fn list<H: Level>(
        &self,
        at: &mut At<'_, H>,
        folder: FileNr,
        after: Mark,
        whose: Whose,
        each: &mut dyn FnMut(Lists<'_, N>),
    ) -> Result<Option<Mark>, FileEnd> {
        self.all.with(at, |all, _| {
            all.may_have_names(folder)?;
            if !all.is_there(folder) && !wrong!(AListDoesntAskTheFolder) {
                return Err(FileEnd::Gone);
            }
            let Some(its) = all.folders.get(&folder) else {
                return Ok(None);
            };
            let mut next = behind(after).max(Mark::SECOND_HALF);
            let mut last = after;
            for _ in 0..self.few.lists {
                let Some((&mark, name)) = its.list.starting_at(&next) else {
                    return Ok(None);
                };
                let one = must(its.names.get(name), "what is listed is there");
                let Is::There { file, .. } = one.is else {
                    return Ok(None);
                };
                let Attr { kind, owner, .. } = all.attr(self.id, file, None, whose);
                each(Lists {
                    name,
                    file,
                    kind,
                    owner,
                    mark,
                });
                last = mark;
                next = behind(mark)
            }
            Ok(Some(last))
        })
    }
    /// The mark of the newest name. Those that come later are behind it.
    pub fn last_mark<H: Level>(&self, at: &mut At<'_, H>, folder: FileNr) -> Result<Mark, FileEnd> {
        self.all.with(at, |all, _| {
            all.may_have_names(folder)?;
            if !all.is_there(folder) {
                return Err(FileEnd::Gone);
            }
            if wrong!(AListOverAnImageHasNoEnd) {
                return Ok(Mark::LAST);
            }
            let next = (all.folders.get(&folder)).map_or(Mark::SECOND_HALF, |its| its.next);
            Ok(Mark::at(next.get().saturating_sub(1)))
        })
    }
    /// The folder that this one is in, also if that was before it was removed, and if that one has gone too. Whoever asks keeps it from that hold on. The root's is
    /// the root. `below` is what the tree below says, if it has this one.
    pub fn above<H: MayAllocate>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        (folder, has): (FileNr, Has),
        below: Option<Result<FileNr, FileEnd>>,
    ) -> Result<Keeps<N, B, S>, FileEnd> {
        let keeper = Self::keeper(this, at, None)?;
        let mut room = Some(Vacant::new(at)?);
        let was = this.all.with(at, |all, at| {
            all.may_have_names(folder)?;
            if !all.is_there(folder) && !wrong!(TheWayUpDoesntAskTheFolder) {
                return all.was_in(at, (folder, has)).map(Some);
            }
            let its = all.folders.get(&folder).and_then(|its| its.above.as_ref());
            let above = match its {
                Some((above, _)) => *above,
                None => must(below, BELOW)?,
            };
            all.counts(above, &keeper, &mut room);
            Ok(None)
        })?;
        Ok(was.unwrap_or(keeper))
    }
    /// The same with its name there, for one of the layer's own. `None` if the tree below says it.
    pub fn called<H: Level>(
        &self,
        at: &mut At<'_, H>,
        folder: FileNr,
    ) -> Result<Option<(FileNr, N)>, FileEnd> {
        self.all.with(at, |all, _| {
            all.may_have_names(folder)?;
            if !all.is_there(folder) {
                return Err(FileEnd::Gone);
            }
            let its = all.folders.get(&folder);
            Ok(its.and_then(|its| its.above.clone()))
        })
    }
    /// The folder of an entry, and its name if that's one of the layer's own.
    pub fn entry_is_at<H: Level>(
        &self,
        at: &mut At<'_, H>,
        aim: &Aim<'_, N>,
    ) -> Result<(FileNr, Option<N>), FileEnd> {
        let here = self.all.with(at, |all, _| all.aimed(aim));
        here.map(|here| (here.folder, here.name))
            .map_err(|_| FileEnd::Gone)
    }

    /// The next one of its end. The layer's last mount and last node have gone, so nobody asks any more. Some who kept a file may still be on their way out,
    /// and they find their record.
    fn ends_one<H: Level>(&self, at: &mut At<'_, H>) -> Left {
        let (_out, left) = self.all.with(at, |all, _| {
            let mut out = Out::nothing();
            if let Some((&nr, its)) = all.folders.first() {
                let name = its.names.first().map(|(name, _)| name.clone());
                match (name, all.folders.get_mut(&nr)) {
                    (Some(name), Some(its)) => {
                        out._name = its.names.take(&name);
                        if let Some((_, one)) = &out._name
                            && let Is::There { entry, place, .. } = &one.is
                        {
                            if let InTheList::At(mark) = place {
                                out._listed = its.list.take(mark)
                            }
                            if !wrong!(TheEndForgetsThePlaces) {
                                out._place = all.places.take(entry)
                            }
                        }
                    }
                    (None, _) | (_, None) => out._folder = all.folders.remove(&nr),
                }
            } else if let Some(&nr) = all.own.first().map(|(nr, _)| nr) {
                out._own = all.own.take(&nr)
            } else if let Some(&nr) = all.gone.first().map(|(nr, _)| nr) {
                out._gone = all.gone.remove(&nr)
            } else {
                // Or very many would go at once, after the last part.
                let no_entry = all.places.first().is_none().then_some(());
                must(no_entry, "each entry has gone with its name");
                return (out, Left::Nothing);
            }
            (out, Left::More)
        });
        left
    }
}
impl<N: Called, B: Below, S: Sys> Ends<S> for Over<N, B, S> {
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        (0..self.few.ends).all(|_| self.ends_one(at) == Left::More)
    }
}

#[cfg(test)]
impl<N: Called, B: Below, S: Sys> All<N, B, S> {
    /// For the model: is all of it as it should be?
    fn check(&self, below: &B) -> Result<(), &'static str> {
        let mut after = FileNr(0);
        let mut entries = 0_u64;
        while let Some((&nr, its)) = self.folders.starting_at(&after) {
            self.checks_a_folder((nr, its), below)?;
            entries = entries.saturating_add(its.own);
            after = nr.next()
        }
        let mut places = 0_u64;
        let mut after = EntryNr(0);
        while let Some((entry, _)) = self.places.starting_at(&after) {
            places = places.saturating_add(1);
            after = EntryNr(entry.0.saturating_add(1))
        }
        if places != entries {
            return Err("an entry is in two places, or in none");
        }
        if self.kept.first().is_some() {
            return Err("nobody has the file, and its record is there");
        }
        Ok(())
    }
    fn checks_a_folder(
        &self,
        (nr, its): (FileNr, &Folder<N, B, S>),
        below: &B,
    ) -> Result<(), &'static str> {
        if !self.is_there(nr) {
            return Err("a folder has gone, and has a name in it");
        }
        let (mut own, mut covered, mut listed) = (0_u64, 0_u64, 0_u64);
        let mut wrong = Ok(());
        each_name(&its.names, (None, None), &mut |name, one| {
            covered = covered.saturating_add(one.covers.into());
            let Is::There {
                entry, file, place, ..
            } = &one.is
            else {
                if !one.covers {
                    wrong = Err("a name is gone that nobody had")
                }
                return;
            };
            own = own.saturating_add(1);
            match place {
                InTheList::AsBelow if !one.covers => {
                    wrong = Err("a name is where the image has none")
                }
                InTheList::AsBelow => {}
                InTheList::At(mark) if its.list.get(mark) == Some(name) => {
                    listed = listed.saturating_add(1)
                }
                InTheList::At(_) => wrong = Err("an entry is somewhere else"),
            }
            if self.places.get(entry) != Some(&(nr, name.clone())) {
                wrong = Err("an entry is somewhere else")
            }
            if let Err(why) = self.checks_a_file((nr, name), *file) {
                wrong = Err(why)
            }
        });
        wrong?;
        let (mut marks, mut behind_it) = (0_u64, Mark::FIRST);
        while let Some((&mark, _)) = its.list.starting_at(&behind_it) {
            marks = marks.saturating_add(1);
            behind_it = behind(mark)
        }
        if marks != listed {
            return Err("a list has a name that has gone");
        }
        if (own, covered) != (its.own, its.covered) {
            return Err("a folder has counted its names wrong");
        }
        // To the top, in no more steps than there are folders here, and a few of the image's.
        let mut here = nr;
        for _ in 0..1000 {
            let above = self.is_in(below, here).map_err(|_| "a folder is nowhere")?;
            if above == here {
                return Ok(());
            }
            here = above
        }
        Err("a folder is below itself")
    }
    /// One that a name of the layer's own leads to.
    fn checks_a_file(&self, place: (FileNr, &N), file: FileNr) -> Result<(), &'static str> {
        if !self.is_there(file) {
            return Err("a name leads to a file that has gone");
        }
        let Some(record) = self.own.get(&file) else {
            return Err("a name of the layer's own leads to a file without a record");
        };
        if self.is_below(file) && record.gone.is_none() {
            return Err("the last name of a file has no room to go");
        }
        if record.kind != Kind::Folder {
            return Ok(());
        }
        let Some(folder) = self.folders.get(&file) else {
            return Err("a folder with a name of the layer's own has no record");
        };
        if folder.rest.is_none() {
            return Err("the end of a folder has no room");
        }
        let (above, name) = (folder.above.as_ref()).ok_or("a folder doesn't know where it is")?;
        if (*above, name) != place {
            return Err("a folder is somewhere else");
        }
        Ok(())
    }
}
/// All that lie between two names. A map goes over its keys only from one of them on, and no name knows the next one.
#[cfg(test)]
fn each_name<N: Called, S: Sys>(
    names: &Map<N, Entry<S>, S>,
    (after, before): (Option<&N>, Option<&N>),
    each: &mut dyn FnMut(&N, &Entry<S>),
) {
    use core::cmp::Ordering;
    let between = |name: &N| {
        if before.is_some_and(|before| name >= before) {
            Ordering::Less
        } else if after.is_some_and(|after| name <= after) {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    };
    if let Some((name, one)) = names.find(between) {
        each_name(names, (after, Some(name)), each);
        each(name, one);
        each_name(names, (Some(name), before), each)
    }
}
#[cfg(test)]
impl<N: Called, B: Below, S: Sys> Over<N, B, S> {
    /// For the model, when nobody has anything any more.
    pub fn check<H: Level>(&self, at: &mut At<'_, H>) -> Result<(), &'static str> {
        self.all.with(at, |all, _| all.check(&self.below))
    }
}
