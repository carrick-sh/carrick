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
    Asker, Asks, Attr, FileEnd, FileId, Key, Listed, ListedEnd, Mark, Name, OwnerBytes, ReadEnd,
    TreeSize, WallTime,
};
use carrick_mem::{AccessError, Array, Bytes, MemObject, Ref, Sys, TakeError, Transfer, UserRange};
use carrick_sync::{At, Current, Drain, PagesL, PositionL, SizeL, Top, TreeL, Until};
use carrick_wire::{Racy, stop, wrong};
use core::{any::Any, ops::ControlFlow};

/// What a tree has of one file for as long as somebody uses it, also when its last name has gone. A tree in memory has its record of the file
/// here. An image has nothing: all of it stays.
pub trait Held: Any + Send + Sync {}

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
    /// Whether it's the same file. It may have been opened by another of its names.
    pub fn same(&self, other: &Which) -> bool {
        match (self, other) {
            (Which::Key(one), Which::Key(other)) => one == other,
            (Which::Held(one, _), Which::Held(other, _)) if wrong!(EachNameIsAFile) => one == other,
            (Which::Held(_, one), Which::Held(_, other)) => {
                core::ptr::addr_eq(&raw const **one, &raw const **other)
            }
            (Which::Key(_), Which::Held(..)) | (Which::Held(..), Which::Key(_)) => false,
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
    pub makes: Makes,
    /// Whether [`Tree::remove_now`] works.
    pub removes_now: Removes,
}
impl Can {
    /// Nobody can change it, and all that is in it stays.
    pub const READ: Can = Can {
        data: Data::InPlace,
        nodes: Lasts::AsLongAsItsTree,
        makes: Makes::NOTHING,
        removes_now: Removes::No,
    };
}
/// How a file's bytes are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Data {
    /// At any place: [`Tree::read`].
    InPlace,
    /// As one text, which the tree makes when somebody asks: [`Tree::text`]. It belongs to whoever has the file open.
    AsAText,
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
}
impl Makes {
    pub const NOTHING: Makes = Makes {
        files: false,
        folders: false,
        links: false,
        special: false,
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
pub trait Note: Any + Send + Sync {}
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
    pub attr: &'a Attr,
    /// By which entry it's meant: the one with the name, or the one by which it was opened. `None` for a root.
    pub entry: Option<EntryNr>,
    pub names: HasNames,
    /// At this moment. A mapping that is made right after it counts as made after the change. For [`Tree::cut`] it's sure.
    pub mapped: Mapped,
    pub notes: &'a mut Notes,
}
/// What is there now. Nobody comes between the look and the change.
pub struct Seen<'a> {
    /// The folder. `None` for a root.
    pub folder: Option<&'a Attr>,
    /// What has the name, or what was asked for. `None` if the name is free.
    pub node: Option<SeenNode<'a>>,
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
    ItIsTheSame(EntryNr),
}
/// The same for [`Tree::cut`].
#[derive(Clone, Copy, Debug)]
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
/// **A personality looks, in the very hold that makes the change.** It may refuse. It takes no memory and waits for nobody. It may take short locks
/// behind [`TreeL`], and look something up, but it walks along nothing. A tree asks it once at most, and only when nothing else is in the way.
///
/// **But a look comes before [`ChangeEnd::NotEmpty`].** It sees whether there are names in the folder, and can say no with a word of its own: Linux
/// tells an `unlink` of a full folder from an `rmdir`. If it allows it, the tree still says no.
pub type Look<'a> = dyn FnMut(&mut At<'_, TreeL>, Seen<'_>) -> Result<(), Refused> + 'a;
/// As [`Look`].
pub type LookAtMove<'a> = dyn FnMut(&mut At<'_, TreeL>, SeenMove<'_>) -> Result<(), Refused> + 'a;
/// As [`Look`], but it takes no lock at all.
pub type LookAtCut<'a> = dyn FnMut(&mut At<'_, PagesL>, SeenCut) -> Result<(), Refused> + 'a;

/// A name in a folder, or something that is open.
#[derive(Clone, Copy)]
pub enum What<'a> {
    Name(&'a Which, Name<'a>),
    /// **The entry by which it was opened,** wherever it has gone since. If that has been removed, it's [`ChangeEnd::Missing`], also if the file
    /// has other names. A root has no entry. So nobody can remove it or give it a name, and that's `Missing` too, but [`Tree::ask`] works.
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
/// [`NewTimes`] of the folders, and of what is in them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamps {
    pub folder: NewTimes,
    pub node: NewTimes,
}
/// What to make.
#[derive(Clone, Copy)]
pub struct New<'a> {
    pub name: Name<'a>,
    pub kind: NewKind<'a>,
    pub runnable: bool,
    /// For whoever [asks](Asker::whose).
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
    pub file: &'a Which,
    pub folder: &'a Which,
    pub name: Name<'a>,
    pub stamps: Stamps,
}
/// What becomes of the attributes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub runnable: Option<bool>,
    /// Of whoever [asks](Asker::whose).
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
/// Where bytes go, and what goes with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteTo {
    pub at: WriteAt,
    /// How long the file may get by this: no byte goes behind it. Only the tree knows where the end is by then. If not one byte has room before it,
    /// that's [`ChangeEnd::TooLarge`].
    ///
    /// Bare: a file's length in bytes.
    pub most: u64,
    pub times: NewTimes,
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
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        bytes: &[u8],
    ) -> Result<(), AccessError>;
    /// The same for bytes that a program may change meanwhile, because it has that page of the file mapped.
    fn takes_racy(
        &mut self,
        at: &mut At<'_, Top>,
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
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        bytes: &[u8],
    ) -> Result<(), AccessError> {
        self.put_bytes(at, me, bytes)
    }
    fn takes_racy(
        &mut self,
        at: &mut At<'_, Top>,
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
    /// Fills all of `to`. If that fails, [`left`](Self::left) has gone down by as much as did come, and those bytes are at the front of `to`. A tree
    /// asks for them in its turn at [`SizeL`], so nobody else changes the file meanwhile.
    fn gives(
        &mut self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError>;
}
impl<S: Sys, L: Iterator<Item = UserRange>> Gives<S> for Transfer<'_, S, L> {
    fn left(&self) -> usize {
        Transfer::left(self)
    }
    fn gives(
        &mut self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        self.get(at, me, to)
    }
}
/// Gets one name after the other, and breaks off when it has enough.
pub type Each<'a> = dyn FnMut(&mut At<'_, PositionL>, Listed<'_>) -> ControlFlow<()> + 'a;

/// A tree of files.
///
/// Whoever calls has a file's [position](PositionL) at most, so a tree may take a turn of its own at a name or a size.
pub trait Tree<S: Sys>: Any + Send + Sync {
    // About itself. None of these waits.
    fn can(&self) -> Can;
    fn custody(&self) -> Custody;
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
    /// The same with its name there. `None` for the root.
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
    /// Where a link leads, all of it.
    fn target(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Bytes<S>, FileEnd>;
    /// As many bytes from there on as `to` has left. Fewer only at the end of the file.
    ///
    /// Bare: a place in the file, and a count of bytes.
    fn read(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        of: &Which,
        from: u64,
        to: &mut dyn Takes<S>,
        until: Until,
    ) -> Result<usize, ReadEnd>;
    /// For a mapping. Whoever maps a file twice gets pages that agree.
    fn object(&self, at: &mut At<'_, PositionL>, of: &Which) -> Result<Ref<MemObject<S>>, FileEnd>;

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
    // 2. A wait has ended, there is no memory, or the tree has no room. All that a change needs is there before its hold.
    // 3. In the hold: the folder is none or has gone, the tree can't have this kind, the name is missing or taken, a folder would go into itself.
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
    /// Only a look. So a question and a mark that follows from the answer are one step.
    fn ask(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _what: What<'_>,
        _until: Until,
        _look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// Takes a name away. The file lives until its last user has gone. A folder has to be empty.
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
    /// runs there, so it says itself [whose](Asker::whose) bytes the look sees.
    fn remove_now(
        &self,
        _at: &mut At<'_, Drain>,
        _whose: Whose,
        _what: What<'_>,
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
    fn change(
        &self,
        _at: &mut At<'_, PositionL>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _change: Change,
        _until: Until,
        _look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    /// Writes what `from` has, one after the other, and says how much is in. That is less only if something came in the way, and an error only if
    /// nothing is in.
    ///
    /// **All that a program writes with one call is one call here,** however long. Otherwise what somebody else writes at the end could come in
    /// between. Between two pages a tree stops for a kill by itself.
    fn write(
        &self,
        _at: &mut At<'_, Top>,
        _by: &Asker<'_, S>,
        _of: &Which,
        _to: WriteTo,
        _from: &mut dyn Gives<S>,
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
        _at: &mut At<'_, Top>,
        _by: &Asker<'_, S>,
        _of: &Which,
        (_len, _times): (u64, NewTimes),
        _until: Until,
        _look: &mut LookAtCut<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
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
