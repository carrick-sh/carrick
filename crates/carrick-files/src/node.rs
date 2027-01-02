//! One file, folder, link or device.
use crate::{
    Asker, Asks, AttributeName, AttributeNames, AttributeText, BadImage, Can, ChangeEnd, Custody,
    Data, EachAttribute, Frozen, Gives, IfThere, Keeps, KeptRoom, Lasts, Link, Look, LookAtChange,
    LookAtCut, LookAtMove, Made, MayWrite, Move, Name, New, NewAttribute, NewNameless, NewTimes,
    OwnerBytes, SaysTimes, Sought, Source, Stamps, SyncLevel, Takes, Tree, WallTime, What, Which,
    Whose, WriteEnd, WriteTo, Writes, Written,
    image::{self, Damaged, Image},
};
use carrick_arch::Pages;
use carrick_mem::{
    AccessError, Array, Bytes, ImageBytes, MemObject, NoMemory, Ref, Sys, TakeError,
};
use carrick_sync::{
    At, Current, Drain, Ended, MayWaitForever, PositionL, SizeL, StreamL, Top, Until,
};
use carrick_wire::{Racy, image::NodeNr, must, stop, wrong};
use core::{ops::ControlFlow, time::Duration};

/// A tree, and which one of it. An image is a small value and stays for as long as the machine, so nobody counts who uses it. All other trees are
/// counted.
///
/// **This is the only place that knows kinds of trees.** Everything else asks the [`Tree`].
enum In<S: Sys> {
    Image(Image, NodeNr),
    Tree(Ref<dyn Tree<S>>, Which),
}

/// One file, folder, link or device: a tree, and which one of it. A small value, cheap to clone, and usable for as long as somebody has it.
///
/// It knows nothing that could change: whoever wants a size or a name asks again. In slice 9, each of these can wait for the
/// host. So all but what a tree says [of itself](Tree::can) take what a wait needs, and nobody calls one with a spinlock held. An image answers
/// at once.
pub struct Node<S: Sys>(In<S>);
impl<S: Sys> Clone for Node<S> {
    fn clone(&self) -> Self {
        Node(match &self.0 {
            In::Image(image, nr) => In::Image(*image, *nr),
            In::Tree(tree, which) => In::Tree(tree.clone(), which.clone()),
        })
    }
}

/// The same for two names of one file. For images, unique across the machine; for made-up trees,
/// the tree builds `nr` from its row and birth so reused entity numbers get distinct file numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId {
    pub tree: TreeId,
    /// Bare: a number that programs see.
    pub nr: u64,
}
/// Another one for each image, and the same for all containers of one image. Images have 1 to 8,192
/// ([`ImageBytes::number`]), and trees of other kinds count from there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeId(
    /// Bare: a number that programs see.
    u64,
);
impl TreeId {
    /// Creates a tree identifier for a non-image tree (images use `1..=8192`).
    ///
    /// Bare: a number that programs see.
    pub const fn new(nr: u64) -> TreeId {
        TreeId(nr)
    }
    /// For a tree in memory: nobody else has it, nor ever had.
    pub fn next<S: Sys>() -> TreeId {
        TreeId(Self::IN_MEMORY.saturating_add(carrick_mem::Nr::new::<S>().get()))
    }
    /// From here on are those of trees in memory.
    ///
    /// Bare: as in [`Self::new`].
    pub const IN_MEMORY: u64 = 0x2_0000;
    /// Bare: a number that programs see.
    pub fn get(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Folder,
    Link,
    /// The owner's bytes say what it is.
    Special,
}
/// When something was made, and last read, written and changed. To write changes it too, and so does a new name or another right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    pub made: WallTime,
    pub read: WallTime,
    pub written: WallTime,
    pub changed: WallTime,
}
impl Times {
    /// For a tree that keeps only one.
    pub const fn all(time: WallTime) -> Times {
        Times {
            made: time,
            read: time,
            written: time,
            changed: time,
        }
    }
    /// When it was last read, if it has been neither written nor changed since. At the same moment is not since.
    pub fn newest_read(&self) -> Option<WallTime> {
        let newest = if wrong!(ReadAtOnceIsReadSince) {
            self.read >= self.written && self.read >= self.changed
        } else {
            self.read > self.written && self.read > self.changed
        };
        newest.then_some(self.read)
    }
    /// Those that have moved are the new ones.
    pub fn with(self, new: NewTimes) -> Times {
        Times {
            made: new.made.unwrap_or(self.made),
            read: new.read.unwrap_or(self.read),
            written: new.written.unwrap_or(self.written),
            changed: new.changed.unwrap_or(self.changed),
        }
    }
}
/// Somebody has read a file, a folder or a link, and its time of reading may move by that. It does if the last one isn't its
/// [newest](Times::newest_read) time, or is `holds` ago.
#[derive(Clone, Copy)]
pub struct WasRead<'a> {
    pub now: &'a dyn Fn() -> WallTime,
    pub holds: Duration,
}
impl WasRead<'_> {
    /// Whether its time moves, if it was last read then.
    pub fn moves(&self, newest: Option<WallTime>, now: WallTime) -> bool {
        let old = |last| now.since(last) >= self.holds && !wrong!(ATimeOfReadingHoldsForEver);
        newest.is_none_or(old)
    }
}
/// All that is known of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr {
    pub id: FileId,
    /// This one counts, also if the owner's bytes say something else.
    pub kind: Kind,
    /// Bare: how many bytes a file has, or the way of a link. 0 for all else.
    pub size: u64,
    /// Bare: how many names it has. A folder has 2, and 1 for each folder in it.
    pub links: u32,
    pub times: Times,
    /// May anybody run it? For a kind of program that has no other rights.
    pub runnable: bool,
    /// What only the kind that wrote it understands. In a tree that can be written, it's what the personality that [asks](Asker::whose) has put there.
    pub owner: OwnerBytes,
}
/// How much is in a whole tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeSize {
    /// Bare: how many bytes it takes where it is, all names and what goes with them included.
    pub bytes: u64,
    /// Bare: how many files, folders, links and devices there are.
    pub files: u64,
    /// How many more bytes a file may still get here, by the tree's own limit or by the machine's, whichever is less. 0 if nobody can write.
    ///
    /// Bare: a count of bytes.
    pub free: u64,
}
/// Where a list goes on: behind one name, whatever has been added or removed since. 0 is the beginning. That it's a number,
/// and which one, says nothing.
///
/// **It's always below 2^62.** Programs get it as a signed number, and a tree over another one needs a bit to say in which of the two it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark(
    /// Bare: a number that programs keep, and give back.
    u64,
);
impl Mark {
    /// The beginning of a folder.
    pub const FIRST: Mark = Mark(0);
    /// Nothing comes behind it, in any folder.
    pub const LAST: Mark = Mark((1 << 62) - 1);
    /// For a tree over another one: its own begin here, and those of the tree below are all less.
    pub const SECOND_HALF: Mark = Mark(1 << 61);
    /// What a program gives back. `None` if nobody can have got that.
    ///
    /// Bare: a number that programs keep, and give back.
    pub fn new(nr: u64) -> Option<Mark> {
        if nr <= Mark::LAST.0 || wrong!(AMarkTakesAllBits) {
            Some(Mark(nr))
        } else {
            None
        }
    }
    /// For a tree, which counts its names and never gets so far.
    ///
    /// Bare: as in [`Self::new`].
    pub fn at(nr: u64) -> Mark {
        match Mark::new(nr) {
            Some(mark) => mark,
            None => stop("no folder has so many names"),
        }
    }
    /// Bare: as in [`Self::new`].
    pub const fn get(self) -> u64 {
        self.0
    }
}
/// One name in a folder.
#[derive(Clone, Copy, Debug)]
pub struct Listed<'a> {
    pub name: Name<'a>,
    /// Bare: [`FileId::nr`] of what has the name.
    pub nr: u64,
    pub kind: Kind,
    /// [`Attr::owner`] of it.
    pub owner: OwnerBytes,
    /// Behind this name.
    pub mark: Mark,
}
/// How a single [`Node::list`] call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListedEnd<B> {
    /// Reached the end of the folder.
    Done,
    /// A made-up tree returned an empty portion with more to scan; breathe and continue from this mark.
    More(Mark),
    /// The caller's callback broke off early.
    Break(B),
}
/// Where a folder is.
pub struct Called<S: Sys> {
    /// The folder that it's in.
    pub above: Node<S>,
    /// Its name there.
    pub name: Bytes<S>,
}
/// Why something with a file came to nothing.
#[derive(Debug)]
pub enum FileEnd {
    Ended(Ended),
    NoMemory,
    /// The image is damaged where somebody looked.
    Damaged,
    /// It isn't of the kind that can do this.
    OtherKind,
    /// The transient entity behind a made-up node no longer exists.
    Gone,
    /// Not permitted at all, whatever the file's rights say.
    Perm,
    /// Access to this node is denied.
    Denied,
    /// The generated path or link target exceeds the maximum length.
    TooLong,
}
/// Why a read to a program's memory came to nothing.
#[derive(Debug)]
pub enum ReadEnd {
    File(FileEnd),
    Memory(AccessError),
}
impl From<Damaged> for FileEnd {
    fn from(_: Damaged) -> FileEnd {
        FileEnd::Damaged
    }
}
impl From<TakeError> for FileEnd {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoMemory.into(),
            TakeError::Killed(why) => FileEnd::Ended(Ended::Killed(why)),
        }
    }
}
impl From<NoMemory> for FileEnd {
    fn from(_: NoMemory) -> FileEnd {
        if wrong!(NoMemoryIsDamage) {
            return FileEnd::Damaged;
        }
        FileEnd::NoMemory
    }
}
impl From<FileEnd> for ReadEnd {
    fn from(why: FileEnd) -> ReadEnd {
        ReadEnd::File(why)
    }
}

impl<S: Sys> Node<S> {
    /// The root of an image. It looks at the head, and whether the root is a folder. A bad one is a refused launch.
    pub fn root_of(image: ImageBytes) -> Result<Node<S>, BadImage> {
        Ok(Node(In::Image(Image::with_root(image)?, NodeNr::ROOT)))
    }
    /// A node of any other tree. A made-up one is a tree [`AsTree`](crate::AsTree).
    pub fn of(tree: Ref<dyn Tree<S>>, which: impl Into<Which>) -> Node<S> {
        Node(In::Tree(tree, which.into()))
    }
    fn ask_its_tree<R>(&self, ask: impl FnOnce(&dyn Tree<S>, &Which) -> R) -> R {
        match &self.0 {
            In::Image(image, nr) => ask(image, &image::key(*nr)),
            In::Tree(tree, which) => ask(&**tree, which),
        }
    }
    /// The same tree for who lies over it, and may ask it in a hold. `None` if it may change or wait.
    pub fn frozen(&self) -> Option<&dyn Frozen<S>> {
        self.its_tree().0.frozen()
    }
    /// For a tree that lies over this one, and asks it all the time.
    pub(crate) fn its_tree(&self) -> (&dyn Tree<S>, Which) {
        match &self.0 {
            In::Image(image, nr) => (image, image::key(*nr)),
            In::Tree(tree, which) => (&**tree, which.clone()),
        }
    }
    fn beside(&self, which: Which) -> Node<S> {
        Node(match &self.0 {
            In::Image(image, _) => In::Image(*image, image::nr(&which)),
            In::Tree(tree, _) => In::Tree(tree.clone(), which),
        })
    }
    fn is_beside(&self, other: &Node<S>) -> bool {
        match (&self.0, &other.0) {
            (In::Image(one, _), In::Image(other, _)) => one.same::<S>(other),
            (In::Tree(one, _), In::Tree(other, _)) => {
                core::ptr::addr_eq(&raw const **one, &raw const **other)
            }
            (In::Image(..), In::Tree(..)) | (In::Tree(..), In::Image(..)) => false,
        }
    }
    /// What its tree can do.
    pub fn can(&self) -> Can {
        self.ask_its_tree(|tree, _| tree.can())
    }
    /// Who may change its tree.
    pub fn custody(&self) -> Custody {
        self.ask_its_tree(|tree, _| tree.custody())
    }
    /// Whether it stays as long as its tree does, unless somebody removes it.
    pub fn lasts(&self) -> Lasts {
        self.ask_its_tree(|tree, which| tree.lasts(which))
    }
    /// Checks whether it still exists for `asks`. What [lasts](Node::lasts) always does.
    pub fn alive<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        asks: Asks,
    ) -> Result<(), FileEnd> {
        self.ask_its_tree(|tree, which| tree.alive(&mut at.lend(), by, which, asks))
    }
    /// Maximum number of bytes that a single [`write_text`](Self::write_text) takes, or `None` if nobody can write a text here.
    ///
    /// Bare: byte count.
    pub fn write_limit(&self) -> Option<usize> {
        self.ask_its_tree(|tree, which| tree.write_limit(which))
    }
    /// Writes a text ([`Data::AsAText`](crate::Data::AsAText)). [`FileEnd::OtherKind`] if nobody can.
    ///
    /// Bare: raw bytes written by the caller.
    pub fn write_text<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        bytes: &[u8],
    ) -> Result<(), FileEnd> {
        self.ask_its_tree(|tree, which| tree.write_text(&mut at.lend(), by, which, bytes))
    }
    /// Whether two nodes are the very same: of one tree, and there the same file. It may have been opened by different names, or be only a number in one
    /// of the two. Two with a birth are the same only if that is the same too.
    pub fn same(&self, other: &Node<S>) -> bool {
        if !self.is_beside(other) {
            return false;
        }
        self.ask_its_tree(|tree, one| {
            other.ask_its_tree(|_, other| match (one, other) {
                (Which::Key(one), Which::Key(other)) => one == other,
                (Which::Held(one, _), Which::Held(other, _)) if wrong!(EachNameIsAFile) => {
                    one == other
                }
                (Which::Key(_) | Which::Held(..), Which::Key(_) | Which::Held(..)) => {
                    tree.id(one) == tree.id(other)
                }
            })
        })
    }
    pub fn id(&self) -> FileId {
        self.ask_its_tree(|tree, which| tree.id(which))
    }

    /// All of a file's text, as it is now.
    pub(crate) fn read_all_text<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        to: &mut Array<u8, S>,
    ) -> Result<(), FileEnd> {
        self.ask_its_tree(|tree, which| tree.text(&mut at.lend(), by, which, to))
    }

    pub fn attr<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<Attr, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Attr, until)?;
        self.ask_its_tree(|tree, which| tree.attr(&mut at.lend(), by, which, until))
    }
    /// [`Tree::pages`].
    pub fn pages<H: MayWaitForever>(&self, at: &mut At<'_, H>) -> Option<Pages> {
        self.ask_its_tree(|tree, which| tree.pages(&mut at.lend(), which))
    }

    /// About the tree that it's in, and the same for all that is in there.
    pub fn whole_tree<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<TreeSize, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::WholeTree, until)?;
        self.ask_its_tree(|tree, _| tree.space(&mut at.lend(), by, until))
    }

    /// What has this name in a folder. `None` if nothing has. It never follows a link.
    pub fn lookup<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        name: Name<'_>,
        until: Until,
    ) -> Result<Option<Node<S>>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Lookup, until)?;
        let found =
            self.ask_its_tree(|tree, which| tree.find(&mut at.lend(), by, which, name, until))?;
        Ok(found.map(|which| self.beside(which)))
    }
    /// The folder that this is in, and what it's called there. `None` for the root. What has no folder of its own may not know: [`Tree::above`].
    pub fn called<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<Option<Called<S>>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Called, until)?;
        let above =
            self.ask_its_tree(|tree, which| tree.above(&mut at.lend(), by, which, until))?;
        Ok(above.map(|(which, name)| Called {
            above: self.beside(which),
            name,
        }))
    }
    /// The folder that a folder is in. The root's is the root.
    pub fn parent<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<Node<S>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Parent, until)?;
        let above =
            self.ask_its_tree(|tree, which| tree.parent(&mut at.lend(), by, which, until))?;
        Ok(self.beside(above))
    }
    /// The names in a folder behind `after`, until `each` breaks off, without `.` and `..`. An image has them in the order of their bytes.
    ///
    /// It may meet damage after `each` has taken some names. Those are good, so a caller gives them out first, and hears of
    /// the damage when it goes on from the last mark. It can't breathe: for a folder that may be large, `each` breaks off
    /// after some hundred names, and the caller breathes and goes on.
    pub fn list<H: MayWaitForever, B>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        after: Mark,
        until: Until,
        mut each: impl FnMut(&mut At<'_, PositionL>, Listed<'_>) -> ControlFlow<B>,
    ) -> Result<ListedEnd<B>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::List, until)?;
        let mut why = None;
        let mut each = |at: &mut At<'_, PositionL>, one: Listed<'_>| match each(at, one) {
            ControlFlow::Continue(()) => ControlFlow::Continue(()),
            ControlFlow::Break(end) => {
                why = Some(end);
                ControlFlow::Break(())
            }
        };
        let at = &mut at.lend();
        let end =
            self.ask_its_tree(|tree, which| tree.list(at, by, which, after, until, &mut each))?;
        Ok(match end {
            ListedEnd::Done => ListedEnd::Done,
            ListedEnd::More(mark) => ListedEnd::More(mark),
            ListedEnd::Break(()) => {
                ListedEnd::Break(must(why, "a list breaks off only if it is told to"))
            }
        })
    }

    /// The mark at which a list that begins now ends, whatever names come while it goes on. See [`Tree::last_mark`](crate::Tree::last_mark).
    pub fn last_mark<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<Mark, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::LastMark, until)?;
        self.ask_its_tree(|tree, which| tree.last_mark(&mut at.lend(), by, which, until))
    }

    /// Bytes of a file, from `from` on, to a program: as many as `to` has left.
    ///
    /// It gives fewer only at the end of the file. After [`AccessError::Fault`], what was copied before it is there. However
    /// much it is, this doesn't breathe, so a caller cuts a long read into stretches.
    ///
    /// The host hears first [what will be read](Tree::wanted_soon).
    ///
    /// Bare: a place in the file, and a count of bytes.
    pub fn read(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        from: u64,
        to: &mut dyn Takes<S>,
        until: Until,
    ) -> Result<usize, ReadEnd> {
        if !wrong!(AReadTellsTheHostNothing) {
            self.wanted_soon(at, from, to.left())
        }
        self.read_in_a_turn(at, me, from, to, until)
    }
    /// The same for whoever has a file's position, or the turn of another file, which gets these bytes. Others may wait for those, so the host hears
    /// of nothing. Whoever can says it [before](Self::wanted_soon).
    ///
    /// Bare: a place in the file, and a count of bytes.
    pub fn read_in_a_turn<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: u64,
        to: &mut dyn Takes<S>,
        until: Until,
    ) -> Result<usize, ReadEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::Read, until)?;
        self.ask_its_tree(|tree, which| tree.read(&mut at.lend(), me, which, from, to, until))
    }
    /// [`Tree::wanted_soon`], for whoever will [read in a turn](Self::read_in_a_turn).
    ///
    /// Bare: a place in the file, and a count of bytes.
    pub fn wanted_soon(&self, at: &mut At<'_, Top>, from: u64, len: usize) {
        self.ask_its_tree(|tree, which| tree.wanted_soon(at, which, from, len))
    }
    /// The same for the kernel's own eyes: the head of a program, and the first line of a script.
    ///
    /// Bare: a place in the file, and bytes that mean something only to the caller.
    pub fn look_at(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        from: u64,
        to: &mut [u8],
        until: Until,
    ) -> Result<usize, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::LookAt, until)?;
        self.wanted_soon(at, from, to.len());
        let mut to = Ours { to, done: 0 };
        let at = &mut at.lend();
        let read = self.ask_its_tree(|tree, which| tree.read(at, me, which, from, &mut to, until));
        read.map_err(|why| match why {
            ReadEnd::File(why) => why,
            ReadEnd::Memory(_) => stop("the kernel can write to its own memory"),
        })
    }
    /// [`Tree::finds`].
    ///
    /// Bare: places in the file.
    pub fn finds<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        from: u64,
        sought: Sought,
        until: Until,
    ) -> Result<Option<u64>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Finds, until)?;
        self.ask_its_tree(|tree, which| tree.finds(&mut at.lend(), by, which, from, sought, until))
    }
    /// [`Tree::object`], for a mapping of a file. Whoever maps it twice gets pages that agree.
    pub fn object<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        writes: MayWrite,
        until: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Object, until)?;
        self.ask_its_tree(|tree, which| tree.object(&mut at.lend(), by, which, writes, until))
    }
    /// Somebody has read it: some of its bytes, its names, or where it leads.
    pub fn was_read<H: MayWaitForever>(&self, at: &mut At<'_, H>, by: &WasRead<'_>) {
        self.ask_its_tree(|tree, which| tree.was_read(&mut at.lend(), which, by))
    }
    /// Where a link leads. All of it: at least one byte and at most [`LONGEST_TARGET`](carrick_wire::image::LONGEST_TARGET),
    /// without a zero.
    pub fn target<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<Bytes<S>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Target, until)?;
        self.ask_its_tree(|tree, which| tree.target(&mut at.lend(), by, which, until))
    }
}

/// The writing half. What each does is said at [`Tree`].
impl<S: Sys> Node<S> {
    /// Only if both are in one tree.
    fn with_a_place<R>(
        &self,
        to: Target<'_, S>,
        ask: impl FnOnce(&dyn Tree<S>, &Which, &Which, &Target<'_, S>) -> Result<R, ChangeEnd>,
    ) -> Result<R, ChangeEnd> {
        if !self.is_beside(to.folder) && !wrong!(AFileGoesToAnotherTree) {
            return Err(ChangeEnd::OtherTree);
        }
        self.ask_its_tree(|tree, which| {
            (to.folder).ask_its_tree(|_, folder| {
                let folder = if wrong!(AFileIsItsOwnFolder) {
                    which
                } else {
                    folder
                };
                ask(tree, which, folder, &to)
            })
        })
    }
    /// [`Tree::make`] in this folder.
    pub fn make<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        new: New<'_>,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Made<Node<S>>, ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Make, until)?;
        let at = &mut at.lend();
        let made = self.ask_its_tree(|tree, which| tree.make(at, by, which, new, until, look))?;
        Ok(made.map(|which| self.beside(which)))
    }
    /// [`Tree::make_nameless`]: a file that has no name, of the tree that this folder is in.
    pub fn make_nameless<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        new: NewNameless,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Node<S>, ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::MakeNameless, until)?;
        let at = &mut at.lend();
        let made =
            self.ask_its_tree(|tree, which| tree.make_nameless(at, by, which, new, until, look));
        Ok(self.beside(made?))
    }
    /// [`Tree::ask`] about this name in this folder, or about itself. **From here on what it gives back is kept.**
    pub fn ask<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        name: Option<Name<'_>>,
        keeps: Keeps,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Node<S>, ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Ask, until)?;
        let at = &mut at.lend();
        let kept = self
            .ask_its_tree(|tree, which| tree.ask(at, by, (what(which, name), keeps), until, look));
        Ok(self.beside(kept?))
    }
    /// [`Tree::remove`] of this name in this folder, or of the entry by which this was opened.
    pub fn remove<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        (name, stamps): (Option<Name<'_>>, Stamps),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Remove, until)?;
        let at = &mut at.lend();
        self.ask_its_tree(|tree, which| tree.remove(at, by, what(which, name), stamps, until, look))
    }
    /// [`Tree::remove_now`] of what this was opened by, for a drain point.
    pub fn remove_now(
        &self,
        at: &mut At<'_, Drain>,
        whose: Whose,
        stamps: Stamps,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        self.ask_its_tree(|tree, which| tree.remove_now(at, whose, which, stamps, look))
    }
    /// [`Tree::rename`] of this name in this folder, or of the entry by which this was opened.
    pub fn rename<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        name: Option<Name<'_>>,
        to: Target<'_, S>,
        until: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Rename, until)?;
        self.with_a_place(to, |tree, which, folder, to| {
            let what = Move {
                from: what(which, name),
                folder,
                name: to.name,
                there: to.there,
                stamps: to.stamps,
            };
            tree.rename(&mut at.lend(), by, what, until, look)
        })
    }
    /// [`Tree::link`]: one more name for this file. `Target::there` says nothing here, because nothing is ever replaced.
    pub fn link<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        to: Target<'_, S>,
        until: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Link, until)?;
        self.with_a_place(to, |tree, file, folder, to| {
            let what = Link {
                file,
                folder,
                name: to.name,
                stamps: to.stamps,
            };
            tree.link(&mut at.lend(), by, what, until, look)
        })
    }
    /// [`Tree::change`].
    pub fn change<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Change, until)?;
        let at = &mut at.lend();
        self.ask_its_tree(|tree, which| tree.change(at, by, which, until, look))
    }
    /// [`Tree::attribute`].
    pub fn attribute<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        name: AttributeName<'_>,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Option<Ref<AttributeText<S>>>, ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Ask, until)?;
        let at = &mut at.lend();
        self.ask_its_tree(|tree, which| tree.attribute(at, by, which, name, until, look))
    }
    /// [`Tree::attribute_names`].
    pub fn attribute_names<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<AttributeNames, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Attr, until)?;
        let at = &mut at.lend();
        self.ask_its_tree(|tree, which| tree.attribute_names(at, by, which, until))
    }
    /// [`Tree::attributes`].
    pub fn attributes<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
        each: &mut EachAttribute<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::List, until)?;
        let at = &mut at.lend();
        self.ask_its_tree(|tree, which| tree.attributes(at, by, which, until, each))
    }
    /// [`Tree::put_attribute`].
    pub fn put_attribute<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        new: NewAttribute<'_, S>,
        until: Until,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Change, until)?;
        let at = &mut at.lend();
        self.ask_its_tree(|tree, which| tree.put_attribute(at, by, which, new, until, look))
    }
    /// [`Tree::take_attribute`].
    pub fn take_attribute<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        name: AttributeName<'_>,
        until: Until,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Change, until)?;
        let at = &mut at.lend();
        self.ask_its_tree(|tree, which| tree.take_attribute(at, by, which, name, until, look))
    }
    /// [`Tree::for_writing`].
    pub fn for_writing<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        times: &SaysTimes<'_>,
        until: Until,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Write, until)?;
        self.ask_its_tree(|tree, which| tree.for_writing(&mut at.lend(), by, which, times, until))
    }
    /// [`Tree::write`].
    pub fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        to: WriteTo<'_>,
        from: &mut dyn Gives<S>,
        until: Until,
    ) -> Result<Written, WriteEnd> {
        self.write_from(at, by, to, &mut AsTheyAre(from), until)
    }
    /// The same from something that has a turn of its own.
    pub(crate) fn write_from<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        to: WriteTo<'_>,
        from: &mut dyn Source<S>,
        until: Until,
    ) -> Result<Written, WriteEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Write, until).map_err(ChangeEnd::File)?;
        self.ask_its_tree(|tree, which| tree.write(&mut at.lend(), by, which, to, from, until))
    }
    /// Copies bytes out of another file into this one, in this one's turn, and says how much is in. Less than was asked for is in if the other file ends
    /// before, or if something came in the way. An error only if nothing is in. The two may be one file. Each byte is copied once.
    ///
    /// The other one's turn nobody asks for. So it may change meanwhile, and a copy to a file's own end goes on through what it has just written.
    ///
    /// What begins at the other file's end or behind it writes nothing, and then the times stay as they are, as on Linux.
    pub fn copies(
        &self,
        at: &mut At<'_, Top>,
        by: &Asker<'_, S>,
        to: WriteTo<'_>,
        from: Part<'_, S>,
        until: Until,
    ) -> Result<Written, CopyEnd> {
        let Part {
            file,
            at: place,
            len,
        } = from;
        let size = file.size_to_copy(at, by, until).map_err(CopyEnd::Source)?;
        let left = if place >= size && !wrong!(ACopyOfNothingSetsTheTimes) {
            0
        } else {
            len
        };
        if !wrong!(ACopyTellsTheHostNothing) {
            file.wanted_soon(at, place, left)
        }
        let mut from = FromAFile {
            file,
            place,
            left,
            until,
            failed: None,
        };
        let written = self.write(at, by, to, &mut from, until);
        match (written, from.failed) {
            (Ok(Written { count: 0, .. }), Some(why)) if !wrong!(ADamagedFileIsAnEmptyOne) => {
                Err(CopyEnd::Source(why))
            }
            (written, _) => written.map_err(CopyEnd::Target),
        }
    }
    /// How long it is, if it has bytes that somebody can copy. A text belongs to whoever has the file open, and here nobody has.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn size_to_copy(
        &self,
        at: &mut At<'_, Top>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<u64, FileEnd> {
        let is = self.attr(at, by, until)?;
        let in_place = is.kind == Kind::File && self.can().data == Data::InPlace;
        if !in_place && !wrong!(AFolderIsCopiedAsAnEmptyFile) {
            return Err(FileEnd::OtherKind);
        }
        Ok(is.size)
    }
    /// [`Tree::cut`].
    ///
    /// Bare: a file's length in bytes.
    pub fn cut<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        to: (u64, &SaysTimes<'_>),
        until: Until,
        look: &mut LookAtCut<'_>,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Cut, until)?;
        self.ask_its_tree(|tree, which| tree.cut(&mut at.lend(), by, which, to, until, look))
    }
    /// [`Tree::keeps_room`].
    pub fn keeps_room<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        room: (KeptRoom, &SaysTimes<'_>),
        until: Until,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::KeepsRoom, until)?;
        self.ask_its_tree(|tree, which| tree.keeps_room(&mut at.lend(), by, which, room, until))
    }
    /// [`Tree::sync`].
    pub fn sync(
        &self,
        at: &mut At<'_, Top>,
        by: &Asker<'_, S>,
        level: SyncLevel,
        until: Until,
    ) -> Result<(), ChangeEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Sync, until)?;
        self.ask_its_tree(|tree, which| tree.sync(at, by, which, level, until))
    }
}
fn what<'a>(which: &'a Which, name: Option<Name<'a>>) -> What<'a> {
    match name {
        Some(name) => What::Name(which, name),
        None => What::Opened(which),
    }
}
/// Where [`Node::rename`] and [`Node::link`] put a name.
pub struct Target<'a, S: Sys> {
    pub folder: &'a Node<S>,
    pub name: Name<'a>,
    pub there: IfThere,
    pub stamps: Stamps,
}

/// Which bytes of a file.
pub struct Part<'a, S: Sys> {
    pub file: &'a Node<S>,
    /// Bare: a place in the file.
    pub at: u64,
    /// Bare: a count of bytes. There may be fewer.
    pub len: usize,
}
/// Why nothing has been copied.
#[derive(Debug)]
pub enum CopyEnd {
    /// The file that is read.
    Source(FileEnd),
    /// The one that is written.
    Target(WriteEnd),
}
/// Bytes that somebody gives without a turn.
struct AsTheyAre<'a, S: Sys>(&'a mut dyn Gives<S>);
impl<S: Sys> Source<S> for AsTheyAre<'_, S> {
    fn in_its_turn(
        &mut self,
        at: &mut At<'_, SizeL>,
        _: &Current<'_, S>,
        writes: &mut Writes<'_, S>,
    ) -> Result<(), Ended> {
        writes(&mut at.lend(), self.0);
        Ok(())
    }
}
/// A file's bytes, for a write to another one.
struct FromAFile<'a, S: Sys> {
    file: &'a Node<S>,
    /// Bare: a place in the file.
    place: u64,
    /// Bare: a count of bytes.
    left: usize,
    until: Until,
    /// Why it gives no more. A write only hears that there is no more.
    failed: Option<FileEnd>,
}
impl<S: Sys> Gives<S> for FromAFile<'_, S> {
    fn left(&self) -> usize {
        self.left
    }
    fn gives(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        let mut page = APage { to, done: 0 };
        let read = (self.file).read_in_a_turn(at, me, self.place, &mut page, self.until);
        let done = page.done;
        self.left = self.left.saturating_sub(done);
        if !wrong!(ACopyReadsOnePlace) {
            self.place = self.place.saturating_add(done as u64)
        }
        match read {
            Ok(_) => Ok(()),
            Err(ReadEnd::Memory(why)) => Err(why),
            Err(ReadEnd::File(why)) => {
                self.failed = Some(why);
                Ok(())
            }
        }
    }
}
/// A part of a file's page, which gets another file's bytes.
pub(crate) struct APage<'a, 'b> {
    pub(crate) to: &'a Racy<'b>,
    /// Bare: a count of bytes.
    pub(crate) done: usize,
}
impl<'b> APage<'_, 'b> {
    /// Where the next ones go.
    ///
    /// Bare: a count of bytes.
    fn next(&mut self, len: usize) -> Racy<'b> {
        let to = self.to.part(self.done, len);
        self.done = self.done.saturating_add(len);
        must(to, "a tree gives no more than was asked for")
    }
}
impl<S: Sys> Takes<S> for APage<'_, '_> {
    fn left(&self) -> usize {
        self.to.len().saturating_sub(self.done)
    }
    fn takes(
        &mut self,
        _: &mut At<'_, StreamL>,
        _: &Current<'_, S>,
        bytes: &[u8],
    ) -> Result<(), AccessError> {
        self.next(bytes.len()).copy_from(bytes);
        Ok(())
    }
    fn takes_racy(
        &mut self,
        _: &mut At<'_, StreamL>,
        _: &Current<'_, S>,
        bytes: &Racy<'_>,
    ) -> Result<(), AccessError> {
        bytes.move_to(&self.next(bytes.len()));
        Ok(())
    }
}

/// The kernel's own memory, for [`Node::look_at`].
struct Ours<'a> {
    /// Bare: a file's bytes.
    to: &'a mut [u8],
    /// Bare: a count of bytes.
    done: usize,
}
impl<S: Sys> Takes<S> for Ours<'_> {
    fn left(&self) -> usize {
        self.to.len().saturating_sub(self.done)
    }
    fn takes(
        &mut self,
        _: &mut At<'_, StreamL>,
        _: &Current<'_, S>,
        bytes: &[u8],
    ) -> Result<(), AccessError> {
        let end = self.done.saturating_add(bytes.len());
        let to = self.to.get_mut(self.done..end);
        must(to, "a tree gives no more than was asked for").copy_from_slice(bytes);
        self.done = end;
        Ok(())
    }
    fn takes_racy(
        &mut self,
        _: &mut At<'_, StreamL>,
        _: &Current<'_, S>,
        bytes: &Racy<'_>,
    ) -> Result<(), AccessError> {
        let end = self.done.saturating_add(bytes.len());
        let to = must(
            self.to.get_mut(self.done..end),
            "a tree gives no more than was asked for",
        );
        bytes.move_to(&Racy::of(to));
        self.done = end;
        Ok(())
    }
}
