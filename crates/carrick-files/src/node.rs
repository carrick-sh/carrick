//! One file, folder, link or device.
use crate::{
    Asker, Asks, BadImage, Key, MAX_TEXT_LEN, MadeUp, More, Name, NameBuf, OwnerBytes, Portion,
    WallTime,
    image::{Damaged, Reader},
};
use carrick_mem::{
    AccessError, Array, Bytes, ImageBytes, MemObject, NoMemory, Ref, Sys, TakeError, Transfer,
    UserRange,
};
use carrick_sync::{At, ChangeL, Current, Drain, Ended, MayWaitForever, Top, Until};
use carrick_wire::{
    image::{Folder, LONGEST_TARGET, NodeNr, What},
    wrong,
};
use core::{any::Any, ops::ControlFlow};

const _: [(); 32] = [(); size_of::<Key>()];

enum In<S: Sys> {
    Image(ImageBytes, NodeNr),
    Made(Ref<dyn MadeUp<S>>, Key),
}

/// One file, folder, link or device. A small value, cheap to clone, and usable for as long as somebody has it.
///
/// It knows nothing that could change: whoever wants a size or a name asks again. In slice 9, each of these can wait for the
/// host. So all but [`id`](Node::id) take what a wait needs, and nobody calls one with a spinlock held. An image answers at
/// once.
pub struct Node<S: Sys>(In<S>);
impl<S: Sys> Clone for Node<S> {
    fn clone(&self) -> Self {
        match &self.0 {
            In::Image(image, nr) => Node(In::Image(*image, *nr)),
            In::Made(tree, key) => Node(In::Made(tree.clone(), *key)),
        }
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
impl Kind {
    fn of(what: What) -> Kind {
        match what {
            What::File(_) => Kind::File,
            What::Folder(_) => Kind::Folder,
            What::Link(_) => Kind::Link,
            What::Special => Kind::Special,
        }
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
    pub modified: WallTime,
    /// May anybody run it? For a kind of program that has no other rights.
    pub runnable: bool,
    /// What only the kind that wrote it understands.
    pub owner: OwnerBytes,
}
/// How much is in a whole tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeSize {
    /// Bare: how many bytes it takes where it is, all names and what goes with them included.
    pub bytes: u64,
    /// Bare: how many files, folders, links and devices there are.
    pub files: u64,
}
/// Where a list goes on: behind one name, whatever has been added or removed since. 0 is the beginning. That it's a number,
/// and which one, says nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mark(
    /// Bare: a number that programs keep, and give back.
    pub u64,
);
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
        let root = Reader::new(image)?.node(NodeNr::ROOT);
        match root {
            Ok((_, What::Folder(_))) => Ok(Node::image(image, NodeNr::ROOT)),
            Ok((_, What::File(_) | What::Link(_) | What::Special)) | Err(Damaged) => {
                Err(BadImage("the root"))
            }
        }
    }
    /// A node inside a [`MadeUp`] tree.
    pub fn made(tree: Ref<dyn MadeUp<S>>, key: Key) -> Node<S> {
        Node(In::Made(tree, key))
    }
    /// If this node belongs to a [`MadeUp`] tree of concrete type `T`, returns a reference to
    /// that tree and this node's [`Key`].
    pub fn tree<T: MadeUp<S>>(&self) -> Option<(&T, Key)> {
        let In::Made(tree, key) = &self.0 else {
            return None;
        };
        let any: &dyn Any = &**tree;
        Some((any.downcast_ref::<T>()?, *key))
    }
    /// Whether this node belongs to a [`MadeUp`] tree.
    pub fn is_made(&self) -> bool {
        matches!(self.0, In::Made(..))
    }
    /// Whether this node is a made-up node whose key carries a birth.
    pub fn has_birth(&self) -> bool {
        matches!(&self.0, In::Made(_, key) if key.has_birth())
    }
    /// Whether this node belongs to a packed image.
    pub fn is_image(&self) -> bool {
        matches!(self.0, In::Image(..))
    }
    /// Checks whether a made-up node still exists for `asks` (`Ok(())` for image nodes).
    pub fn alive<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        asks: Asks,
    ) -> Result<(), FileEnd> {
        match &self.0 {
            In::Image(..) => Ok(()),
            In::Made(tree, key) => tree.alive(&mut at.lend::<Drain>(), by, *key, asks),
        }
    }
    /// Maximum number of bytes a single [`write`](Self::write) reads from the caller's buffer,
    /// or `None` if this node is read-only.
    ///
    /// Bare: byte count.
    pub fn write_limit(&self) -> Option<usize> {
        match &self.0 {
            In::Image(..) => None,
            In::Made(tree, key) => tree.write_limit(*key),
        }
    }
    /// Writes `bytes` to a writable made-up node (returns [`FileEnd::OtherKind`] for read-only or image nodes).
    ///
    /// Bare: raw bytes written by the caller.
    pub fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        bytes: &[u8],
    ) -> Result<(), FileEnd> {
        match &self.0 {
            In::Image(..) => Err(FileEnd::OtherKind),
            In::Made(tree, key) => tree.write(&mut at.lend::<Drain>(), by, *key, bytes),
        }
    }
    /// Whether two nodes identify the exact same node (same tree instance and key, including
    /// `Key::birth` for made-up nodes).
    pub fn same(&self, other: &Node<S>) -> bool {
        match (&self.0, &other.0) {
            (In::Image(a, na), In::Image(b, nb)) => na == nb && a.number::<S>() == b.number::<S>(),
            (In::Made(ta, ka), In::Made(tb, kb)) => {
                ka == kb
                    && core::ptr::eq(
                        (&**ta as *const dyn MadeUp<S>).cast::<()>(),
                        (&**tb as *const dyn MadeUp<S>).cast::<()>(),
                    )
            }
            (In::Image(..), In::Made(..)) | (In::Made(..), In::Image(..)) => false,
        }
    }
    fn image(image: ImageBytes, nr: NodeNr) -> Node<S> {
        Node(In::Image(image, nr))
    }
    pub fn id(&self) -> FileId {
        match &self.0 {
            In::Image(image, nr) => FileId {
                tree: TreeId(image.number::<S>()),
                nr: nr.get().into(),
            },
            In::Made(tree, key) => tree.id(*key),
        }
    }
    fn image_parts(&self) -> Result<(ImageBytes, NodeNr), FileEnd> {
        match &self.0 {
            In::Image(image, nr) => Ok((*image, *nr)),
            In::Made(..) => Err(FileEnd::OtherKind),
        }
    }
    fn reader(image: ImageBytes) -> Result<Reader, Damaged> {
        // It was right when the root was made.
        Reader::new(image).map_err(|_| Damaged)
    }
    fn folder(image: ImageBytes, nr: NodeNr) -> Result<(Reader, Folder), FileEnd> {
        let reader = Self::reader(image)?;
        match reader.node(nr)?.1 {
            What::Folder(folder) => Ok((reader, folder)),
            What::File(_) | What::Link(_) | What::Special => Err(FileEnd::OtherKind),
        }
    }
    /// All of a file's bytes, where they are in the image.
    ///
    /// Bare: what they mean, only programs know.
    fn content(&self) -> Result<&'static [u8], FileEnd> {
        let (image, nr) = self.image_parts()?;
        let reader = Self::reader(image)?;
        match reader.node(nr)?.1 {
            What::File(all) => Ok(reader.bytes(Some(all.piece()))?),
            What::Folder(_) if wrong!(AFolderReadsAsAnEmptyFile) => Ok(&[]),
            What::Folder(_) | What::Link(_) | What::Special => Err(FileEnd::OtherKind),
        }
    }

    /// Before somebody reads so many of its bytes.
    ///
    /// Bare: a place in the file, and a count of bytes.
    fn wanted_soon(&self, at: &mut At<'_, Top>, from: u64, len: usize) -> Result<(), FileEnd> {
        let (image, nr) = self.image_parts()?;
        if let What::File(all) = Self::reader(image)?.node(nr)?.1 {
            image.wanted_soon::<S>(at, all, from, len)
        }
        Ok(())
    }

    /// Generates all portions of a made-up node's text into `to`, enforcing `limit`.
    #[inline(never)]
    pub(crate) fn read_all_text<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        to: &mut Array<u8, S>,
    ) -> Result<(), FileEnd> {
        match &self.0 {
            In::Image(..) => Err(FileEnd::OtherKind),
            In::Made(tree, key) => Self::read_portions(&**tree, *key, at, by, MAX_TEXT_LEN, to),
        }
    }
    #[inline(never)]
    fn read_portions<H: MayWaitForever>(
        tree: &dyn MadeUp<S>,
        key: Key,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        limit: usize,
        to: &mut Array<u8, S>,
    ) -> Result<(), FileEnd> {
        const MAX_PORTIONS: usize = 64;
        let mut mark = Mark(0);
        for _ in 0..MAX_PORTIONS {
            let more = tree.text(&mut at.lend::<ChangeL>(), by, key, mark, to)?;
            if to.len() > limit {
                return Err(FileEnd::Damaged);
            }
            match more {
                More::No => return Ok(()),
                More::Yes(next) => {
                    if next == mark {
                        return Err(FileEnd::Damaged);
                    }
                    mark = next;
                }
            }
        }
        Err(FileEnd::Damaged)
    }

    pub fn attr<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<Attr, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Attr, until)?;
        #[cfg(not(carrick_planted))]
        let _ = until;
        match &self.0 {
            In::Image(image, nr) => {
                let (node, what) = Self::reader(*image)?.node(*nr)?;
                let facts = node.facts();
                Ok(Attr {
                    id: self.id(),
                    kind: Kind::of(what),
                    size: match what {
                        What::File(bytes) => bytes.piece().len(),
                        What::Link(_) if wrong!(ALinkHasNoSize) => 0,
                        What::Link(way) => way.len(),
                        What::Folder(_) | What::Special => 0,
                    },
                    links: if wrong!(EachFileHasOneName) {
                        1
                    } else {
                        facts.links
                    },
                    modified: facts.modified,
                    runnable: facts.runnable || wrong!(AnythingRuns),
                    owner: facts.owner,
                })
            }
            In::Made(tree, key) => tree.attr(&mut at.lend::<Drain>(), by, *key),
        }
    }

    /// About the tree that it's in, and the same for all that is in there.
    pub fn whole_tree<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<TreeSize, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::WholeTree, until)?;
        #[cfg(not(carrick_planted))]
        let _ = (at, me, until);
        match &self.0 {
            In::Image(image, _) => Ok(Self::reader(*image)?.size()),
            In::Made(..) => Ok(TreeSize { files: 0, bytes: 0 }),
        }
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
        #[cfg(not(carrick_planted))]
        let _ = until;
        match &self.0 {
            In::Image(image, nr) => Self::lookup_image(*image, *nr, name),
            In::Made(tree, key) => Self::lookup_made(tree, *key, at, by, name),
        }
    }
    #[inline(never)]
    fn lookup_image(
        image: ImageBytes,
        nr: NodeNr,
        name: Name<'_>,
    ) -> Result<Option<Node<S>>, FileEnd> {
        let (reader, folder) = Self::folder(image, nr)?;
        let Some((name, to)) = reader.find(folder, name)? else {
            return Ok(None);
        };
        reader.follow(nr, name, to)?;
        Ok(Some(Node::image(image, to)))
    }
    #[inline(never)]
    fn lookup_made<H: MayWaitForever>(
        tree: &Ref<dyn MadeUp<S>>,
        key: Key,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        name: Name<'_>,
    ) -> Result<Option<Node<S>>, FileEnd> {
        let Some(found) = tree.find(&mut at.lend::<Drain>(), by, key, name)? else {
            return Ok(None);
        };
        Ok(Some(Node(In::Made(tree.clone(), found))))
    }
    /// The folder that a folder is in, and what it's called there. `None` for the root.
    pub fn called<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<Option<Called<S>>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::Called, until)?;
        #[cfg(not(carrick_planted))]
        let _ = until;
        match &self.0 {
            In::Image(image, nr) => Self::called_image(*image, *nr, at),
            In::Made(tree, key) => Self::called_made(tree, *key, at, by),
        }
    }
    #[inline(never)]
    fn called_image<H: MayWaitForever>(
        image: ImageBytes,
        nr: NodeNr,
        at: &mut At<'_, H>,
    ) -> Result<Option<Called<S>>, FileEnd> {
        let (reader, folder) = Self::folder(image, nr)?;
        let Some((above, name)) = reader.above(folder)? else {
            return Ok(None);
        };
        let name = Bytes::new(at, name.bytes())?;
        let above = Node::image(image, above);
        Ok(Some(Called { above, name }))
    }
    #[inline(never)]
    fn called_made<H: MayWaitForever>(
        tree: &Ref<dyn MadeUp<S>>,
        key: Key,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
    ) -> Result<Option<Called<S>>, FileEnd> {
        let mut name_buf = NameBuf::new();
        let Some(above_key) = tree.above(&mut at.lend::<Drain>(), by, key, &mut name_buf)? else {
            return Ok(None);
        };
        if name_buf.is_empty() || Name::new(name_buf.as_bytes()).is_err() {
            return Err(FileEnd::Damaged);
        }
        let name = Bytes::new(at, name_buf.as_bytes())?;
        Ok(Some(Called {
            above: Node(In::Made(tree.clone(), above_key)),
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
        #[cfg(not(carrick_planted))]
        let _ = until;
        match &self.0 {
            In::Image(image, nr) => {
                let (_, folder) = Self::folder(*image, *nr)?;
                if *nr == NodeNr::ROOT && wrong!(TheRootHasNoParent) {
                    return Err(FileEnd::Damaged);
                }
                Ok(Node::image(*image, folder.parent()))
            }
            In::Made(tree, key) => Self::parent_made(tree, *key, at, by),
        }
    }
    #[inline(never)]
    fn parent_made<H: MayWaitForever>(
        tree: &Ref<dyn MadeUp<S>>,
        key: Key,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
    ) -> Result<Node<S>, FileEnd> {
        let mut name_buf = NameBuf::new();
        let Some(above_key) = tree.above(&mut at.lend::<Drain>(), by, key, &mut name_buf)? else {
            return Ok(Node(In::Made(tree.clone(), key)));
        };
        Ok(Node(In::Made(tree.clone(), above_key)))
    }
    /// The names in a folder behind `after`, until `each` breaks off. In the order of their bytes, without `.` and `..`.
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
        each: impl FnMut(&mut At<'_, H>, Listed<'_>) -> ControlFlow<B>,
    ) -> Result<ListedEnd<B>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, by.me, crate::later::Op::List, until)?;
        #[cfg(not(carrick_planted))]
        let _ = until;
        match &self.0 {
            In::Image(image, nr) => Self::list_image(*image, *nr, at, after, each),
            In::Made(tree, key) => Self::list_made(&**tree, *key, at, by, after, each),
        }
    }
    #[inline(never)]
    fn list_made<H: MayWaitForever, B>(
        tree: &dyn MadeUp<S>,
        key: Key,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        after: Mark,
        mut each: impl FnMut(&mut At<'_, H>, Listed<'_>) -> ControlFlow<B>,
    ) -> Result<ListedEnd<B>, FileEnd> {
        const MAX_PORTIONS: usize = 8;
        let mut mark = after;
        let mut portion = Portion::new();
        for _ in 0..MAX_PORTIONS {
            portion.clear();
            let more = tree.list(&mut at.lend::<Drain>(), by, key, mark, &mut portion)?;
            if portion.is_empty() {
                if wrong!(AnEmptyPortionIsTheEnd) {
                    return Ok(ListedEnd::Done);
                }
                return Ok(match more {
                    More::No => ListedEnd::Done,
                    More::Yes(next) => ListedEnd::More(next),
                });
            }
            for one in portion.iter() {
                if let ControlFlow::Break(why) = each(at, one) {
                    return Ok(ListedEnd::Break(why));
                }
            }
            match more {
                More::No => return Ok(ListedEnd::Done),
                More::Yes(next) => mark = next,
            }
        }
        Ok(ListedEnd::More(mark))
    }
    fn list_image<H: MayWaitForever, B>(
        image: ImageBytes,
        nr: NodeNr,
        at: &mut At<'_, H>,
        after: Mark,
        mut each: impl FnMut(&mut At<'_, H>, Listed<'_>) -> ControlFlow<B>,
    ) -> Result<ListedEnd<B>, FileEnd> {
        let (reader, folder) = Self::folder(image, nr)?;
        // An image's mark is how many names came before it. No folder has as many as the largest number.
        let mut place = u32::try_from(after.0).unwrap_or(u32::MAX);
        // So the order is looked at across two calls too.
        let mut before = match place.checked_sub(1).and_then(|last| folder.name(last)) {
            Some(last) if !wrong!(ACallForgetsTheOrder) => Some(reader.name(last)?.0),
            Some(_) | None => None,
        };
        while let Some(entry_nr) = folder.name(place) {
            let (name, to) = reader.name(entry_nr)?;
            if before.is_some_and(|before| before >= name) && !wrong!(AnyOrderWillDo) {
                return Err(FileEnd::Damaged);
            }
            let (node, what) = reader.follow(nr, entry_nr, to)?;
            let its_own = place;
            place = place.saturating_add(1);
            let mark = if wrong!(AMarkIsTheNameItself) {
                its_own
            } else {
                place
            };
            let one = Listed {
                name,
                nr: to.get().into(),
                kind: Kind::of(what),
                owner: node.facts().owner,
                mark: Mark(mark.into()),
            };
            if let ControlFlow::Break(why) = each(at, one) {
                return Ok(ListedEnd::Break(why));
            }
            before = Some(name);
        }
        Ok(ListedEnd::Done)
    }

    /// Bytes of a file, from `from` on, to a program: as many as `to` has left.
    ///
    /// It gives fewer only at the end of the file. After [`AccessError::Fault`], what was copied before it is there. However
    /// much it is, this doesn't breathe, so a caller cuts a long read into stretches.
    ///
    /// Bare: a place in the file, and a count of bytes.
    pub fn read<L: Iterator<Item = UserRange>>(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        from: u64,
        to: &mut Transfer<'_, S, L>,
        until: Until,
    ) -> Result<usize, ReadEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::Read, until)?;
        #[cfg(not(carrick_planted))]
        let _ = until;
        let rest = behind(self.content()?, from);
        let wanted = to.left();
        let some = rest.get(..wanted).unwrap_or(rest);
        self.wanted_soon(at, from, some.len())?;
        to.put_bytes(at, me, some).map_err(ReadEnd::Memory)?;
        if wrong!(ReadGoesPastTheEnd) {
            return Ok(wanted);
        }
        Ok(some.len())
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
        #[cfg(not(carrick_planted))]
        let _ = (me, until);
        let rest = behind(self.content()?, from);
        let some = rest.get(..to.len()).unwrap_or(rest);
        self.wanted_soon(at, from, some.len())?;
        if let Some(to) = to.get_mut(..some.len()) {
            to.copy_from_slice(some)
        }
        Ok(some.len())
    }
    /// For a mapping of a file. Whoever maps it twice gets pages that agree.
    pub fn object<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
    ) -> Result<Ref<MemObject<S>>, FileEnd> {
        let (image, nr) = self.image_parts()?;
        match Self::reader(image)?.node(nr)?.1 {
            What::File(bytes) => Ok(MemObject::of_file(at, image, bytes)?),
            What::Folder(_) | What::Link(_) | What::Special => Err(FileEnd::OtherKind),
        }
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
        #[cfg(not(carrick_planted))]
        let _ = until;
        match &self.0 {
            In::Image(image, nr) => Self::target_image(*image, *nr, at),
            In::Made(tree, key) => Self::target_made(&**tree, *key, at, by),
        }
    }
    #[inline(never)]
    fn target_image<H: MayWaitForever>(
        image: ImageBytes,
        nr: NodeNr,
        at: &mut At<'_, H>,
    ) -> Result<Bytes<S>, FileEnd> {
        let reader = Self::reader(image)?;
        let way = match reader.node(nr)?.1 {
            What::Link(way) => reader.bytes(Some(way))?,
            What::File(_) | What::Folder(_) | What::Special => {
                return Err(FileEnd::OtherKind);
            }
        };
        if way.contains(&0) && !wrong!(AZeroIsALetter) {
            return Err(FileEnd::Damaged);
        }
        Ok(Bytes::new(at, way)?)
    }
    #[inline(never)]
    fn target_made<H: MayWaitForever>(
        tree: &dyn MadeUp<S>,
        key: Key,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
    ) -> Result<Bytes<S>, FileEnd> {
        if tree.attr(&mut at.lend::<Drain>(), by, key)?.kind != Kind::Link {
            return Err(FileEnd::OtherKind);
        }
        let mut buf = Array::new();
        Self::read_portions(tree, key, at, by, LONGEST_TARGET, &mut buf)?;
        if buf.is_empty() {
            return Err(FileEnd::Damaged);
        }
        if buf.contains(&0) && !wrong!(AZeroIsALetter) {
            return Err(FileEnd::Damaged);
        }
        Ok(Bytes::from_array(buf))
    }
}
/// Nothing if that is behind the end.
///
/// Bare: a file's bytes, and a place in it.
fn behind(file: &'static [u8], from: u64) -> &'static [u8] {
    let rest = usize::try_from(from).ok().and_then(|from| file.get(from..));
    rest.unwrap_or_default()
}
