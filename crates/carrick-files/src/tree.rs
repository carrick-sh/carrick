//! One interface for every tree of files: `DESIGN.md` 4.11, and the plan on #5439.
//!
//! **Nobody outside this crate asks which kind of tree something is in.** They ask what it [can](Tree::can) do, and a tree of a new kind needs no
//! new question.
//!
//! **Everything here can wait and can end early,** but for [`Tree::remove_now`], and what says of itself that it never does. An image, a made-up
//! tree and a tree in memory never wait. A folder of the host's will.
//!
//! **A tree that can't be written has nothing to say about that:** each function of that half answers [`ChangeEnd::ReadOnly`] by itself.
use crate::{
    Asker, Asks, Attr, AttributeText, FileEnd, FileId, Key, Kind, Listed, ListedEnd, Mark, Name,
    OwnerBytes, ReadEnd, TreeSize, WallTime,
};
use carrick_arch::Pages;
use carrick_mem::{
    AccessError, Array, Bytes, Itself, MemObject, Ref, Sys, TakeError, Transfer, UserRange,
};
pub use carrick_mem::{Grows, KeptRoom, Sought};
use carrick_sync::{
    At, Current, Drain, Ended, Law, Level, Locked, PagesL, PositionL, SizeL, StreamL, Top, TreeL,
    Until,
};
use carrick_wire::{Racy, stop, wrong};
use core::{any::Any, ops::ControlFlow};

/// What a tree has of one file for as long as somebody uses it, also when its last name has gone. A tree in memory has its record of the file
/// here. An image has nothing: all of it stays.
pub trait Held: Itself + Send + Sync {}

/// One file, folder, link or device of a tree. What it means, only that tree knows.
#[derive(Clone)]
pub enum Which {
    /// For a tree that has to keep nothing.
    Key(Key),
    /// By which entry it was opened, and the tree's record of it.
    Held(EntryNr, Ref<dyn Held>),
}
impl Which {
    /// For a tree that gives out nothing else.
    pub fn key(&self) -> Key {
        match self {
            Which::Key(key) => *key,
            Which::Held(..) => stop("a file of another tree"),
        }
    }
    /// The same, for a tree with records.
    pub fn held(&self) -> (EntryNr, &Ref<dyn Held>) {
        match self {
            Which::Held(entry, held) => (*entry, held),
            Which::Key(_) => stop("a file of another tree"),
        }
    }
}
impl From<Key> for Which {
    fn from(key: Key) -> Which {
        Which::Key(key)
    }
}

/// What a tree can do. It says so once and for all. Whoever needs to know more of a tree adds a line here, in neutral words, and never asks for
/// its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Can {
    pub data: Data,
    pub nodes: Lasts,
    /// Whether a look gets [`SeenNode::notes`].
    pub notes: TakesNotes,
    pub makes: Makes,
    /// Whether [`Tree::remove_now`] works.
    pub removes_now: Removes,
    /// What a look-up of one name is sure to find.
    pub finds: Finds,
    /// Whether its files have [attributes](Tree::attribute).
    pub attributes: HasAttributes,
}
impl Can {
    /// Nobody can change it, and all that is in it stays.
    pub const READ: Can = Can {
        data: Data::InPlace,
        nodes: Lasts::AsLongAsItsTree,
        notes: TakesNotes::No,
        makes: Makes::NOTHING,
        removes_now: Removes::No,
        finds: Finds::TheExactName,
        attributes: HasAttributes::Yes,
    };
}
/// Whether a file of a tree can have names with values beside its bytes. A tree with `Yes` may still be one that nobody can change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HasAttributes {
    /// It makes up what is in it.
    No,
    Yes,
}
/// The name of an attribute. The tree knows nothing of what it means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributeName<'a>(&'a [u8]);
impl<'a> AttributeName<'a> {
    /// Bare: a count of bytes.
    pub const LONGEST: usize = 255;
    /// `None` if it's empty, or longer than any may be.
    ///
    /// Bare: only programs know what it means.
    pub fn new(name: &'a [u8]) -> Option<Self> {
        (1..=Self::LONGEST)
            .contains(&name.len())
            .then_some(AttributeName(name))
    }
    /// Bare: as in [`new`](Self::new).
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
}
/// All names of a file's attributes together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttributeNames {
    /// Bare: how many they are.
    pub many: usize,
    /// Bare: so many bytes are in them.
    pub bytes: usize,
}
/// What [`Tree::put_attribute`] does if the name is there, and if it isn't.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutIf {
    Always,
    /// Or else it's [`ChangeEnd::Taken`].
    Free,
    /// Or else it's [`ChangeEnd::Missing`].
    There,
}
/// What becomes of an attribute.
pub struct NewAttribute<'a, S: Sys> {
    pub name: AttributeName<'a>,
    /// Bare: only programs know what it means. It has been copied from there already, and the tree keeps this very copy.
    pub value: Bytes<S>,
    pub when: PutIf,
}
/// Whether a tree finds a name that is there in other letters, such as `A` for `a`. It's for a personality whose programs expect that. In a tree that
/// doesn't, it has to go through the folder's list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finds {
    /// The name with these bytes. A host's folder may find others too, but it can't promise that.
    TheExactName,
    /// Also one in other letters. Whoever made the tree has said [which are the same](crate::SameNames::Letters).
    NamesInAnyLetters,
}
/// How a file's bytes are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Data {
    /// At any place: [`Tree::read`].
    InPlace,
    /// As one text, which the tree makes when somebody asks: [`Tree::text`]. It belongs to whoever has the file open.
    AsAText,
}
/// Whether a personality can leave [`Notes`] at a file. A tree that nobody can change has no record of a file, and so no place for them. A layer over it
/// has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakesNotes {
    No,
    Yes,
}
/// Whether something is there as long as its tree is, unless somebody removes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lasts {
    AsLongAsItsTree,
    /// It may go by itself, as what is told of a process does.
    MayGo,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removes {
    No,
    Yes,
}
/// What can be made in a tree. Whatever isn't here is [`ChangeEnd::NotThisKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Makes {
    pub files: bool,
    pub folders: bool,
    pub links: bool,
    pub special: bool,
    /// Files without a name: [`Tree::make_nameless`].
    pub nameless: bool,
}
impl Makes {
    pub const NOTHING: Makes = Makes {
        files: false,
        folders: false,
        links: false,
        special: false,
        nameless: false,
    };
}
/// Who may change a tree. So whoever wants to remember a name, a size or a page asks this first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Custody {
    /// Nobody. So it may be remembered for ever.
    Frozen,
    /// Only this machine.
    Owned,
    /// Anybody, also without this machine. So nothing may be remembered.
    Shared,
}

/// Which of two personalities asks. A tree keeps something for each, and gives nobody what is the other's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Whose {
    #[default]
    First,
    Second,
}
/// Something of a personality's at a file or folder: that somebody is running it, or that nobody may remove it now.
pub trait Note: Itself + Send + Sync {}
/// The place for one [`Note`] of each personality. It's a part of a tree's own record of the file. So it goes with that, and nobody has to hear of
/// the end. Only a look sees it.
#[derive(Default)]
pub struct Notes {
    first: Option<Ref<dyn Note>>,
    second: Option<Ref<dyn Note>>,
}
impl Notes {
    pub const fn new() -> Notes {
        Notes {
            first: None,
            second: None,
        }
    }
    pub fn of(&mut self, whose: Whose) -> &mut Option<Ref<dyn Note>> {
        match whose {
            Whose::First => &mut self.first,
            Whose::Second => &mut self.second,
        }
    }
}

/// A file or a folder. No number comes twice in a tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileNr(
    /// Bare: it only tells files of a tree apart, and programs see it.
    pub u64,
);
impl FileNr {
    pub const ROOT: FileNr = FileNr(1);
    pub fn next(self) -> FileNr {
        FileNr(self.0.wrapping_add(1))
    }
}
/// An entry of a folder: one name of one file. **It keeps its number when it gets another name or goes to another folder,** and nobody gets the
/// number again while the tree lives. So a personality can mark one name of a file, and not all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntryNr(
    /// Bare: it only tells entries of a tree apart.
    pub u64,
);
/// Whether anybody has a file mapped, or [says so](Tree::object) without any page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapped {
    No,
    Yes,
}
/// Whether there are names in a folder. For all else it's `No`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HasNames {
    No,
    Yes,
}
/// A file, folder, link or device, as a look sees it.
pub struct SeenNode<'a> {
    /// All of it is as it is in this hold, but for the size. **The tree reads that without a lock,** as it does [`Self::mapped`]. It's a length that the
    /// file has had: never older than the last write or cut that was over before this hold. One that goes on just now may show or not. Whoever has to
    /// be sure of a length looks in [`Tree::cut`].
    pub attr: &'a Attr,
    /// By which entry it's meant: the one with the name, or the one by which it was opened. `None` for a root, for a file that has no name or only now
    /// gets one, for one that was only looked up in a layer, and in a tree that nobody can change.
    pub entry: Option<EntryNr>,
    /// What this entry is called in its folder in this very hold, before the change, as it's written there. It's that entry's own name, also if the file
    /// has others. `None` if there is no entry.
    pub name: Option<Name<'a>>,
    /// In a tree that nobody can change it's `Yes` for each folder. Nobody can remove one there, so it doesn't count them.
    pub names: HasNames,
    /// A number that the tree reads without a lock. **It never misses a mapping that was there before this hold.** It may still see one that has just
    /// gone, and one that is made right after it counts as made after the change. In a tree that nobody can change it's `No`, because nobody counts.
    pub mapped: Mapped,
    /// `None` only if the tree [says so](Can::notes).
    pub notes: Option<&'a mut Notes>,
}
impl<'a> SeenNode<'a> {
    /// One that nobody can change or take away.
    pub(crate) fn that_stays(attr: &'a Attr, notes: Option<&'a mut Notes>) -> Self {
        SeenNode {
            attr,
            entry: None,
            name: None,
            names: match attr.kind {
                Kind::Folder => HasNames::Yes,
                Kind::File | Kind::Link | Kind::Special => HasNames::No,
            },
            mapped: Mapped::No,
            notes,
        }
    }
}
/// What is there now. Nobody comes between the look and the change.
pub struct Seen<'a> {
    /// The folder. `None` for a root, and where a tree doesn't know it for what is open: a file may have names in several.
    pub folder: Option<&'a Attr>,
    /// What has the name, or what was asked for. `None` if the name is free.
    pub node: Option<SeenNode<'a>>,
    /// The name is free, and a yes of this look makes something that has it. `None` for every other question, and in a tree that can't know it yet.
    ///
    /// **After a yes nothing may fail any more, so these numbers are true when the hold ends.** A personality with a table of its own, such as of who
    /// has what open, puts the new one in during the look, and nobody finds the file before its record. After a no nobody gets the file's number, and
    /// the entry's goes to the next one that is made.
    pub new: Option<SeenNew<'a>>,
}
/// What something new will be called, and whose it will be.
#[derive(Debug, PartialEq, Eq)]
pub struct SeenNew<'a> {
    pub file: FileId,
    pub entry: EntryNr,
    /// [`New::owner`], and the look may change it. Only here it sees the folder's as it is, so what something new has from its folder is never an old one.
    pub owner: &'a mut OwnerBytes,
}
/// The same for [`Tree::rename`], and [`Tree::link`].
pub struct SeenMove<'a> {
    pub from: Option<&'a Attr>,
    pub to: &'a Attr,
    /// What gets the name.
    pub node: SeenNode<'a>,
    /// What has it now.
    pub there: Option<SeenThere<'a>>,
}
/// What has the new name already.
pub enum SeenThere<'a> {
    Another(SeenNode<'a>),
    /// The very file that gets the name, by this entry. What there is to know of it is said already. It's the same entry if the name stays as it is,
    /// and then a move that may go on changes nothing.
    ItIsTheSame(SeenEntry<'a>),
}
/// An entry of a file that a look sees already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeenEntry<'a> {
    pub nr: EntryNr,
    /// As [`SeenNode::name`]. If this is another entry than the one that moves, this name goes.
    pub name: Option<Name<'a>>,
}
/// The same for [`Tree::cut`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeenCut {
    /// Bare: a file's length in bytes.
    pub from: u64,
    /// Bare: a file's length in bytes.
    pub to: u64,
    /// Nobody can map it between the look and the cut.
    pub mapped: Mapped,
}
/// A personality doesn't allow it. It has kept its reason for itself, and the tree has changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;
/// **A personality looks, in the very hold that makes the change.** It may refuse. It takes no memory and waits for nobody. Of locks it may
/// take only some at `ObjectL`, because a tree's lock is apart from the kernel's one. It may look something up, but it walks along nothing. A tree asks it once at most, and only when nothing else is in the way.
///
/// **But a look comes before [`ChangeEnd::NotEmpty`].** It sees whether there are names in the folder, and can say no with a word of its own: Linux
/// tells an `unlink` of a full folder from an `rmdir`. If it allows it, the tree still says no.
pub type Look<'a> = dyn FnMut(&mut At<'_, TreeL>, Seen<'_>) -> Result<(), Refused> + 'a;
/// As [`Look`].
pub type LookAtMove<'a> = dyn FnMut(&mut At<'_, TreeL>, SeenMove<'_>) -> Result<(), Refused> + 'a;
/// The look of [`Tree::change`], which also says what becomes of the attributes. **It makes the new ones from those that it sees.** So of two who change
/// different parts of the owner's bytes at once, neither loses what the other one did.
pub type LookAtChange<'a> = dyn FnMut(&mut At<'_, TreeL>, Seen<'_>) -> Result<Change, Refused> + 'a;
/// As [`Look`], but it takes no lock at all.
pub type LookAtCut<'a> = dyn FnMut(&mut At<'_, PagesL>, SeenCut) -> Result<(), Refused> + 'a;

/// A name in a folder, or something that is open.
#[derive(Clone, Copy)]
pub enum What<'a> {
    Name(&'a Which, Name<'a>),
    /// **For [`Tree::remove`] and [`Tree::rename`] the entry by which it was opened,** wherever it has gone since. If that has been removed, it's
    /// [`ChangeEnd::Missing`], also if the file has other names. A root has no entry, and so it's `Missing` too.
    ///
    /// For [`Tree::ask`] the file itself, also if it has no name any more. Then the look gets no entry.
    Opened(&'a Which),
}
/// Which times change with something, and to what. Only whoever asks for the change knows.
///
/// A file's length may change in a hold of its own. So for a moment somebody may see the new length with the old times, but never once the change is
/// over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NewTimes {
    pub made: Option<WallTime>,
    pub read: Option<WallTime>,
    pub written: Option<WallTime>,
    pub changed: Option<WallTime>,
}
/// Says the [`NewTimes`] of a file whose bytes change. It's asked once, in the file's turn: whoever gets that later never brings an older time.
pub type SaysTimes<'a> = dyn Fn() -> NewTimes + 'a;
/// [`NewTimes`] of the folders, and of what is in them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamps {
    pub folder: NewTimes,
    pub node: NewTimes,
}
/// What somebody wants to have in the hand after [`Tree::ask`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keeps {
    File,
    /// Also the entry, for whoever [removes it later](Tree::remove_now) at a drain point, where there is no memory to ask for. A tree that needs some to
    /// write down that a name has gone takes it now.
    FileAndName,
}
/// Whether whoever maps a file may write to it by that, now or later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MayWrite {
    No,
    Yes,
}
/// A file without a name.
#[derive(Clone, Copy)]
pub struct NewNameless {
    pub runnable: bool,
    /// For whoever [asks](Asker::whose).
    pub owner: OwnerBytes,
    pub times: NewTimes,
    pub later: MayGetAName,
}
/// Whether [`Tree::link`] may give a file its first name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MayGetAName {
    No,
    Yes,
}
/// What to make.
#[derive(Clone, Copy)]
pub struct New<'a> {
    pub name: Name<'a>,
    pub kind: NewKind<'a>,
    pub runnable: bool,
    /// For whoever [asks](Asker::whose). The look [can still change it](SeenNew::owner).
    pub owner: OwnerBytes,
    /// Of what is new, and of its folder.
    pub stamps: Stamps,
}
#[derive(Clone, Copy)]
pub enum NewKind<'a> {
    File,
    Folder,
    /// Bare: where it leads. Only programs know what that means.
    Link(&'a [u8]),
    /// The owner's bytes say what.
    Special,
}
/// The name led to nothing, or to something already. It's open now either way, and that was one step.
pub enum Made<T> {
    New(T),
    There(T),
}
impl<T> Made<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Made<U> {
        match self {
            Made::New(node) => Made::New(f(node)),
            Made::There(node) => Made::There(f(node)),
        }
    }
}
/// What [`Tree::rename`] does if the new name isn't free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfThere {
    Replace,
    /// [`ChangeEnd::Taken`].
    Refuse,
    /// The two change places.
    Swap,
}
/// Where a name goes.
#[derive(Clone, Copy)]
pub struct Move<'a> {
    pub from: What<'a>,
    pub folder: &'a Which,
    pub name: Name<'a>,
    pub there: IfThere,
    pub stamps: Stamps,
}
/// One more name for a file.
#[derive(Clone, Copy)]
pub struct Link<'a> {
    /// **The file itself, and not the entry by which it was opened.** It may have lost that one and still have others. A file that has no name any more
    /// gets none, and is [`ChangeEnd::Missing`]. One that never had any may get its first: [`MayGetAName`].
    pub file: &'a Which,
    pub folder: &'a Which,
    pub name: Name<'a>,
    pub stamps: Stamps,
}
/// What becomes of the attributes: what a [`LookAtChange`] gives back. What is `None` stays as it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub runnable: Option<bool>,
    /// Of whoever [asks](Asker::whose), all of them. What should stay is taken from what the look sees.
    pub owner: Option<OwnerBytes>,
    pub times: NewTimes,
}
/// Where bytes go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteAt {
    /// Bare: a place in the file.
    Place(u64),
    /// Wherever that is by then. It's found and written under one turn, so two who write there never write over each other.
    End,
}
/// What [`Tree::finds`] says of a file without holes that is so long: all of it is bytes, and the only hole is its end.
///
/// Bare: a file's length in bytes, and places in it.
pub fn without_holes(len: u64, from: u64, sought: Sought) -> Option<u64> {
    (from < len).then_some(match sought {
        Sought::Bytes => from,
        Sought::AHole => len,
    })
}
/// Where bytes go, and what goes with them.
#[derive(Clone, Copy)]
pub struct WriteTo<'a> {
    pub at: WriteAt,
    /// How long the file may get by this: no byte goes behind it. Only the tree knows where the end is by then. If not one byte has room before it,
    /// that's [`ChangeEnd::TooLarge`].
    ///
    /// Bare: a file's length in bytes.
    pub most: u64,
    pub times: &'a SaysTimes<'a>,
}
/// What is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// Behind the last byte. Whoever wrote at the end goes on from there.
    ///
    /// Bare: a place in the file.
    pub end: u64,
    /// Bare: a count of bytes.
    pub count: usize,
}
/// How much of a file has to be where its tree is kept, and not only in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncLevel {
    Data,
    DataAndAttributes,
}

/// Why nothing has changed.
#[derive(Debug)]
pub enum ChangeEnd {
    File(FileEnd),
    /// Nobody can change this tree.
    ReadOnly,
    /// Nothing has that name, or the entry has gone.
    Missing,
    Taken,
    /// The folder has been removed.
    FolderGone,
    /// It should be a folder.
    NoFolder,
    /// There are names in it.
    NotEmpty,
    /// A folder can't go into itself, or into one that is in it.
    IntoItself,
    /// The two are in different trees.
    OtherTree,
    /// This tree can't have something like it.
    NotThisKind,
    /// The tree is as large as it may be.
    NoRoom,
    /// It would be longer than whoever asks may make it: [`WriteTo::most`].
    TooLarge,
    Refused(Refused),
}
impl From<FileEnd> for ChangeEnd {
    fn from(why: FileEnd) -> ChangeEnd {
        ChangeEnd::File(why)
    }
}
impl From<Ended> for ChangeEnd {
    fn from(why: Ended) -> ChangeEnd {
        ChangeEnd::File(FileEnd::Ended(why))
    }
}
impl From<TakeError> for ChangeEnd {
    fn from(why: TakeError) -> ChangeEnd {
        ChangeEnd::File(why.into())
    }
}
impl From<Refused> for ChangeEnd {
    fn from(why: Refused) -> ChangeEnd {
        ChangeEnd::Refused(why)
    }
}
/// Why nothing has been written.
#[derive(Debug)]
pub enum WriteEnd {
    Change(ChangeEnd),
    Memory(AccessError),
}
impl From<ChangeEnd> for WriteEnd {
    fn from(why: ChangeEnd) -> WriteEnd {
        WriteEnd::Change(why)
    }
}

/// Where a file's bytes go: to a program, or to the kernel itself.
pub trait Takes<S: Sys> {
    /// Bare: a count of bytes.
    fn left(&self) -> usize;
    /// Bare: a file's bytes. What they mean, only programs know.
    fn takes(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        bytes: &[u8],
    ) -> Result<(), AccessError>;
    /// The same for bytes that a program may change meanwhile, because it has that page of the file mapped.
    fn takes_racy(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        bytes: &Racy<'_>,
    ) -> Result<(), AccessError>;
}
impl<S: Sys, L: Iterator<Item = UserRange>> Takes<S> for Transfer<'_, S, L> {
    fn left(&self) -> usize {
        Transfer::left(self)
    }
    fn takes(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        bytes: &[u8],
    ) -> Result<(), AccessError> {
        self.put_bytes(at, me, bytes)
    }
    fn takes_racy(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        bytes: &Racy<'_>,
    ) -> Result<(), AccessError> {
        self.put(at, me, bytes)
    }
}
/// Where they come from.
pub trait Gives<S: Sys> {
    /// Bare: a count of bytes.
    fn left(&self) -> usize;
    /// Fills all of `to`. If there is less after all, because another file has become shorter, it fills the front, and the write ends there. If that
    /// fails, [`left`](Self::left) has gone down by as much as did come, and those bytes are at the front of `to`. A tree
    /// asks for them in its turn, so nobody else changes the file meanwhile, and only once it has the place for them.
    fn gives(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError>;
}
/// What a write takes its bytes from. Most give them as they are. A pipe has a turn of its own, and takes it here.
pub trait Source<S: Sys> {
    /// Calls `writes` once, with whoever gives the bytes, and with all that it needs for that.
    ///
    /// A tree asks this in the file's turn. So **the file's turn comes first, and the pipe's in it,** and whoever only reads the pipe never waits for the
    /// file.
    fn in_its_turn(
        &mut self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        writes: &mut Writes<'_, S>,
    ) -> Result<(), Ended>;
}
/// A whole write, of which a [`Source`] knows nothing.
pub type Writes<'a, S> = dyn FnMut(&mut At<'_, StreamL>, &mut dyn Gives<S>) + 'a;
impl<S: Sys, L: Iterator<Item = UserRange>> Gives<S> for Transfer<'_, S, L> {
    fn left(&self) -> usize {
        Transfer::left(self)
    }
    fn gives(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        self.get(at, me, to)
    }
}
/// Gets one name after the other, and breaks off when it has enough.
pub type EachAttribute<'a> =
    dyn FnMut(&mut At<'_, PositionL>, AttributeName<'_>) -> ControlFlow<()> + 'a;
/// Gets one name after the other, and breaks off when it has enough.
pub type Each<'a> = dyn FnMut(&mut At<'_, PositionL>, Listed<'_>) -> ControlFlow<()> + 'a;

struct Alone;
impl Law for Alone {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// [`Tree::ask`] of a tree that nobody can change, or that has no record of a file. Nothing has to be kept there, and nobody is in the way.
pub(crate) fn ask_where_nobody_writes<S: Sys>(
    tree: &impl Tree<S>,
    at: &mut At<'_, PositionL>,
    by: &Asker<'_, S>,
    what: What<'_>,
    until: Until,
    look: &mut Look<'_>,
) -> Result<Which, ChangeEnd> {
    let (folder, which) = match what {
        What::Name(folder, name) => {
            let found = tree.find(at, by, folder, name, until)?;
            (Some(folder), found.ok_or(ChangeEnd::Missing)?)
        }
        What::Opened(which) => (None, which.clone()),
    };
    let folder = match folder {
        Some(folder) => Some(tree.attr(at, by, folder, until)?),
        None => None,
    };
    sees_what_stays(tree, at, by, (folder.as_ref(), &which), until, look)?;
    Ok(which)
}
// In a function of its own, or there would be room for the attributes of both at each step.
#[inline(never)]
fn sees_what_stays<S: Sys>(
    tree: &impl Tree<S>,
    at: &mut At<'_, PositionL>,
    by: &Asker<'_, S>,
    (folder, which): (Option<&Attr>, &Which),
    until: Until,
    look: &mut Look<'_>,
) -> Result<(), ChangeEnd> {
    let attr = match folder {
        Some(folder) if wrong!(ALookSeesItsFolder) => *folder,
        Some(_) | None => tree.attr(at, by, which, until)?,
    };
    let node = Some(SeenNode::that_stays(&attr, None));
    // A look runs in a hold, so that it takes no lock there that it couldn't take elsewhere. Nobody else has this one.
    let hold = Locked::<Alone, TreeL, S>::new(Alone);
    let seen = Seen {
        folder,
        node,
        new: None,
    };
    hold.with(at, |_, at| look(at, seen))?;
    Ok(())
}
/// A tree of files.
///
/// Whoever calls has a file's [position](PositionL) at most, so a tree may take a turn of its own at a name or a size.
pub trait Tree<S: Sys>: Any + Send + Sync {
    // About itself. None of these waits.
    fn can(&self) -> Can;
    fn custody(&self) -> Custody;
    /// The same tree for who lies over it. `None` if it may change or wait.
    fn frozen(&self) -> Option<&dyn Frozen<S>> {
        None
    }
    /// **No two files that somebody still has share a number,** whatever has been removed meanwhile. So two [`Which`] of one tree are the same file if
    /// this is the same.
    fn id(&self, of: &Which) -> FileId;
    /// Whether this one stays: [`Can::nodes`] for a single one.
    fn lasts(&self, of: &Which) -> Lasts;

    /// How much is in it.
    fn space(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<TreeSize, FileEnd>;
    // Reading.
    fn attr(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Attr, FileEnd>;
    /// So many pages of a file are there, if this tree can have less or more of them than its size says: a hole has none, and room behind the end has
    /// some. `None` for all else. It isn't in the [attributes](Attr), because those go many ways, and hardly anybody wants to know this.
    ///
    /// Nobody may leave it out, or a tree over another one could lose it in silence.
    fn pages(&self, at: &mut At<'_, PositionL>, of: &Which) -> Option<Pages>;
    /// Whether it's still there.
    fn alive(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        asks: Asks,
    ) -> Result<(), FileEnd>;
    /// What has this name in a folder. It never follows a link.
    fn find(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: &Which,
        name: Name<'_>,
        until: Until,
    ) -> Result<Option<Which>, FileEnd>;
    /// The folder that a folder is in. The root's is the root.
    fn parent(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Which, FileEnd>;
    /// The same with its name there, as both are now. `None` for the root.
    ///
    /// A tree that keeps its files knows this of any of them, by the entry by which it was opened: where that is now, or [`FileEnd::Gone`]. In others
    /// a file can have several names, and nobody knows which one is meant: [`FileEnd::OtherKind`].
    fn above(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd>;
    /// The names behind `after`. One that stays comes exactly once, whatever comes and goes meanwhile. No lock is held as `each` gets them.
    fn list(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: &Which,
        after: Mark,
        until: Until,
        each: &mut Each<'_>,
    ) -> Result<ListedEnd<()>, FileEnd>;
    /// The folder's last mark now. Each name that comes later is behind it.
    ///
    /// A name that somebody changes comes again at the end of the list, so a program that renames each name it gets would never be done. Whoever lists a
    /// folder asks this at the first read after an open or a rewind, and goes no further. A tree that nobody changes has no such end.
    fn last_mark(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _folder: &Which,
        _until: Until,
    ) -> Result<Mark, FileEnd> {
        Ok(Mark::LAST)
    }
    /// Where a link leads, all of it.
    fn target(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Bytes<S>, FileEnd>;
    /// Somebody will read so many bytes from there on. A tree whose bytes the host has to bring says so to it.
    ///
    /// That may take long, and it happens on this CPU. So nobody has a lock here, not even a file's position, and [`read`](Self::read) doesn't do it.
    ///
    /// Nobody may leave it out, or a tree over another one could lose it in silence.
    ///
    /// Bare: a place in the file, and a count of bytes.
    fn wanted_soon(&self, at: &mut At<'_, Top>, of: &Which, from: u64, len: usize);
    /// As many bytes from there on as `to` has left. Fewer only at the end of the file.
    ///
    /// Bare: a place in the file, and a count of bytes.
    fn read(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        of: &Which,
        from: u64,
        to: &mut dyn Takes<S>,
        until: Until,
    ) -> Result<usize, ReadEnd>;
    /// Where the next bytes of a file are from there on, or the next [hole](Sought::AHole). `None` from its end on, and where no more bytes come. What
    /// it says may be old as soon as it has.
    ///
    /// A tree that knows of no holes answers with [`without_holes`]. Nobody may leave it out, or a tree over another one could lose them in silence.
    ///
    /// Bare: places in the file.
    fn finds(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        from: u64,
        sought: Sought,
        until: Until,
    ) -> Result<Option<u64>, FileEnd>;
    /// For a mapping, of something [kept](Self::ask). Whoever maps a file twice gets pages that agree.
    ///
    /// A touch of such a mapping may come from whoever copies between a pipe and a program's memory, with the pipe's turn. Pages in memory keep nobody waiting
    /// there. If the host brings them, all who use that pipe wait for the host.
    ///
    /// For one that may write, the file's bytes have to be the tree's own. So a layer copies them up first, and that may find no room. A mapping that
    /// only reads hears nothing but a [`FileEnd`].
    fn object(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        writes: MayWrite,
        until: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd>;
    /// A look and no change, so a question and a mark that follows from the answer are one step. It gives back what it has looked at, **kept:** from
    /// that hold on the file can't end, whatever becomes of its names. What [`find`](Self::find) gives back may be only a number. So whoever opens
    /// something asks here, and only what is kept goes to [`object`](Self::object), [`link`](Self::link), [`change`](Self::change),
    /// [`write`](Self::write), [`cut`](Self::cut) and [`remove_now`](Self::remove_now).
    ///
    /// **After a yes of the look nothing may fail any more.** So a mark or a record that it has made is true as soon as the hold ends.
    ///
    /// Every tree has it. One in which everything stays gives back its key.
    fn ask(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        what: (What<'_>, Keeps),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd>;

    // Texts, for a tree with `Data::AsAText`.
    /// All of it, as it is now.
    ///
    /// Bare: a file's bytes.
    fn text(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _to: &mut Array<u8, S>,
    ) -> Result<(), FileEnd> {
        Err(FileEnd::OtherKind)
    }
    /// How long a text may be that somebody [writes](Self::write_text). `None` if nobody can.
    ///
    /// Bare: a count of bytes.
    fn write_limit(&self, _of: &Which) -> Option<usize> {
        None
    }
    /// Bare: what a program has written there, all of it.
    fn write_text(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _text: &[u8],
    ) -> Result<(), FileEnd> {
        Err(FileEnd::OtherKind)
    }

    // Writing. Whoever asks hears the first of these that is so, in this order:
    //
    // 1. This tree can't be written, or the two are in different trees.
    // 2. A wait has ended, or there is no memory. All that a change needs of that is there before its hold.
    // 3. In the hold: the folder is none or has gone, the tree can't have this kind, the name is missing or taken, a folder would go into itself. Then
    //    the tree has no room. So a file that is there is opened in a full tree too.
    // 4. What the look says.
    // 5. There are names in the folder that should go.
    //
    // So nothing but the last can come after a look that has said yes. A look that sees names there and still says yes leaves no mark.
    /// Makes something new in a folder. **If the name isn't free, the look sees what has it, and that is opened,** all in one step.
    fn make(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _folder: &Which,
        _new: New<'_>,
        _until: Until,
        _look: &mut Look<'_>,
    ) -> Result<Made<Which>, ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// Makes a file that is in no folder. It goes with its last user. [`remove`](Self::remove) and [`rename`](Self::rename) say `Missing`, and
    /// [`link`](Self::link) gives it its first name if it [may get one](MayGetAName). From then on it's a file like any other.
    ///
    /// `folder` is only for the look. Nothing in it changes, not even its times, and it may have been removed already.
    fn make_nameless(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _folder: &Which,
        _new: NewNameless,
        _until: Until,
        _look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// Takes a name away. The file lives until its last user has gone. A folder has to be empty. That is the one thing that may still fail after a look has
    /// said yes: a personality may have a word of its own for a folder with names in it, so it looks first. What the look has left at the folder stays then.
    fn remove(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _what: What<'_>,
        _stamps: Stamps,
        _until: Until,
        _look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// The same at a drain point, for whoever takes away a name as a program ends. It never waits. [`Can::removes_now`] says whether it works. Nobody
    /// runs there, so it says itself [whose](Asker::whose) bytes the look sees. It takes the entry by which this was opened, and never a name: to find one
    /// may have to wait, and there is no memory to ask for. So whoever wants this later has [kept the name too](Keeps::FileAndName).
    fn remove_now(
        &self,
        _at: &mut At<'_, Drain>,
        _whose: Whose,
        _of: &Which,
        _stamps: Stamps,
        _look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// Gives an entry another name, another folder or both. Nobody sees both names, or neither. A folder has to stay outside of itself.
    fn rename(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _what: Move<'_>,
        _until: Until,
        _look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    fn link(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _what: Link<'_>,
        _until: Until,
        _look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// Changes the attributes of the file itself, also if it has no name any more. The look decides to what, in the hold in which they change.
    fn change(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _until: Until,
        _look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    // Attributes: names with a value each that a personality keeps at a file. Each sees only its own, for whoever [asks](Asker::whose).
    //
    // **The look comes first here,** before anybody hears whether the name is there or whether there is room. It doesn't hear that either, so it must leave
    // no mark.
    /// The value of one, if it's there. It never changes, so whoever has it reads it without a lock.
    fn attribute(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        _name: AttributeName<'_>,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Option<Ref<AttributeText<S>>>, ChangeEnd> {
        self.ask(at, by, (What::Opened(of), Keeps::File), until, look)?;
        Ok(None)
    }
    /// How long all names are, without going over them.
    fn attribute_names(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _until: Until,
    ) -> Result<AttributeNames, FileEnd> {
        Ok(AttributeNames::default())
    }
    /// All names. One that stays comes exactly once, whatever comes and goes meanwhile. So they may be more than [`Self::attribute_names`] has said.
    /// No lock is held as `each` gets them.
    fn attributes(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _until: Until,
        _each: &mut EachAttribute<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        Ok(ListedEnd::Done)
    }
    /// Only the times that the look gives back change with it, and what else it says.
    fn put_attribute(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _new: NewAttribute<'_, S>,
        _until: Until,
        _look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// [`ChangeEnd::Missing`] if it isn't there.
    fn take_attribute(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _name: AttributeName<'_>,
        _until: Until,
        _look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// Somebody opens a [kept](Self::ask) file for writing. **From here on it has bytes that may change:** only then may anybody [write](Self::write) to it, or
    /// ask for an [object](Self::object) that may be written. Whoever [cuts](Self::cut) it has the same.
    ///
    /// A layer copies the file here, and only the first time. That may find no room, a damaged image or a kill, and then nothing has changed. So it comes
    /// once nothing else can go wrong. `times` are for that first time: on Linux a file has changed by it.
    ///
    /// Nobody may leave it out, or a tree over another one would lose a write.
    fn for_writing(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        times: &SaysTimes<'_>,
        until: Until,
    ) -> Result<(), ChangeEnd>;
    /// Writes what `from` has, one after the other, and says how much is in. That is less only if something came in the way, and an error only if
    /// nothing is in.
    ///
    /// **All that a program writes with one call is one call here,** however long. Otherwise what somebody else writes at the end could come in
    /// between. Between two pages a tree stops for a kill by itself.
    fn write(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _to: WriteTo<'_>,
        _from: &mut dyn Source<S>,
        _until: Until,
    ) -> Result<Written, WriteEnd> {
        Err(ChangeEnd::ReadOnly.into())
    }
    /// Makes a file so long, shorter or longer. Afterwards nobody sees a byte behind the end, in no mapping either.
    ///
    /// This look sees no notes, because it takes no lock. A personality that has to know one marks the file with [`Self::ask`] before, and takes the
    /// mark away after.
    ///
    /// Bare: a file's length in bytes.
    fn cut(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        (_len, _times): (u64, &SaysTimes<'_>),
        _until: Until,
        _look: &mut LookAtCut<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// Keeps room for bytes that come later, in something that is [open for writing](Self::for_writing). If there isn't enough for all of it, nothing has
    /// changed, and no time has moved.
    ///
    /// Nobody may leave it out, or a tree that takes bytes would say that nobody can write there.
    fn keeps_room(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        room: (KeptRoom, &SaysTimes<'_>),
        until: Until,
    ) -> Result<(), ChangeEnd>;
    /// Returns once it lasts as far as the tree does. A tree that nobody can change has nothing to do.
    fn sync(
        &self,
        _at: &mut At<'_, Top>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _level: SyncLevel,
        _until: Until,
    ) -> Result<(), ChangeEnd> {
        Ok(())
    }
}

/// An entry of a tree that nobody changes, and the file that it leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub entry: EntryNr,
    pub file: FileNr,
}
/// A tree that never changes and never waits, as a layer over it asks it. Its [custody](Tree::custody) is [`Custody::Frozen`].
///
/// **None of these takes a token, so whoever asks may hold anything.** They take no lock and no memory either, and ask in a few steps, whatever is in the
/// tree. An answer stays right for ever. So most of them come before a hold, and only what depends on a name that is found there is asked in it.
///
/// Files go by [the number that programs see](Tree::id).
pub trait Frozen<S: Sys>: Tree<S> {
    /// How the tree itself calls a file.
    fn which(&self, file: FileNr) -> Which;
    /// The first numbers that none of its files and entries has. Whoever lies over it counts on from there.
    fn free_numbers(&self) -> Found;
    /// What has this name in a folder. **Two names of one file are two entries,** so an entry's number is never the file's.
    fn entry(&self, folder: FileNr, name: Name<'_>) -> Result<Option<Found>, FileEnd>;
    /// What an entry is called.
    fn called(&self, entry: EntryNr) -> Result<Name<'_>, FileEnd>;
    /// The folder above one. The root's is the root.
    fn folder_above(&self, folder: FileNr) -> Result<FileNr, FileEnd>;
    /// Bare: how many names a folder has.
    fn count(&self, folder: FileNr) -> Result<u64, FileEnd>;
}
