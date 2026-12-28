//! One file, folder, link or device.
use crate::{
    BadImage, Name, OwnerBytes, WallTime,
    image::{Damaged, Reader},
};
use carrick_mem::{
    AccessError, Bytes, ImageBytes, MemObject, NoMemory, Ref, Sys, TakeError, Transfer, UserRange,
};
use carrick_sync::{At, Current, Ended, MayWaitForever, Top, Until};
use carrick_wire::{
    image::{Folder, NodeNr, What},
    wrong,
};
use core::{marker::PhantomData, ops::ControlFlow};

/// One file, folder, link or device. A small value, cheap to clone, and usable for as long as somebody has it.
///
/// It knows nothing that could change: whoever wants a size or a name asks again. In slice 9, each of these can wait for the
/// host. So all but [`id`](Node::id) take what a wait needs, and nobody calls one with a spinlock held. An image answers at
/// once.
pub struct Node<S: Sys> {
    image: ImageBytes,
    nr: NodeNr,
    of: PhantomData<fn() -> S>,
}
impl<S: Sys> Clone for Node<S> {
    fn clone(&self) -> Self {
        Node { ..*self }
    }
}

/// The same for two names of one file, and for nothing else in the machine.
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
            Ok((_, What::Folder(_))) => Ok(Node::new(image, NodeNr::ROOT)),
            Ok((_, What::File(_) | What::Link(_) | What::Special)) | Err(Damaged) => {
                Err(BadImage("the root"))
            }
        }
    }
    fn new(image: ImageBytes, nr: NodeNr) -> Node<S> {
        let of = PhantomData;
        Node { image, nr, of }
    }
    /// The same in another place of this image.
    fn beside(&self, nr: NodeNr) -> Node<S> {
        Node::new(self.image, nr)
    }
    pub fn id(&self) -> FileId {
        FileId {
            tree: TreeId(self.image.number::<S>()),
            nr: self.nr.get().into(),
        }
    }
    fn reader(&self) -> Result<Reader, Damaged> {
        // It was right when the root was made.
        Reader::new(self.image).map_err(|_| Damaged)
    }
    fn folder(&self) -> Result<(Reader, Folder), FileEnd> {
        let image = self.reader()?;
        match image.node(self.nr)?.1 {
            What::Folder(folder) => Ok((image, folder)),
            What::File(_) | What::Link(_) | What::Special => Err(FileEnd::OtherKind),
        }
    }
    /// All of a file's bytes, where they are in the image.
    ///
    /// Bare: what they mean, only programs know.
    fn content(&self) -> Result<&'static [u8], FileEnd> {
        let image = self.reader()?;
        match image.node(self.nr)?.1 {
            What::File(all) => Ok(image.bytes(Some(all.piece()))?),
            What::Folder(_) if wrong!(AFolderReadsAsAnEmptyFile) => Ok(&[]),
            What::Folder(_) | What::Link(_) | What::Special => Err(FileEnd::OtherKind),
        }
    }

    /// Before somebody reads so many of its bytes.
    ///
    /// Bare: a place in the file, and a count of bytes.
    fn wanted_soon(&self, at: &mut At<'_, Top>, from: u64, len: usize) -> Result<(), FileEnd> {
        if let What::File(all) = self.reader()?.node(self.nr)?.1 {
            self.image.wanted_soon::<S>(at, all, from, len)
        }
        Ok(())
    }

    pub fn attr<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Attr, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::Attr, until)?;
        #[cfg(not(carrick_planted))]
        let _ = (at, me, until);
        let (node, what) = self.reader()?.node(self.nr)?;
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
        Ok(self.reader()?.size())
    }

    /// What has this name in a folder. `None` if nothing has. It never follows a link.
    pub fn lookup<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        name: Name<'_>,
        until: Until,
    ) -> Result<Option<Node<S>>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::Lookup, until)?;
        #[cfg(not(carrick_planted))]
        let _ = (at, me, until);
        let (image, folder) = self.folder()?;
        let Some((name, to)) = image.find(folder, name)? else {
            return Ok(None);
        };
        image.follow(self.nr, name, to)?;
        Ok(Some(self.beside(to)))
    }
    /// The folder that a folder is in, and what it's called there. `None` for the root.
    pub fn called<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Option<Called<S>>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::Called, until)?;
        #[cfg(not(carrick_planted))]
        let _ = (me, until);
        let (image, folder) = self.folder()?;
        let Some((above, name)) = image.above(folder)? else {
            return Ok(None);
        };
        let name = Bytes::new(at, name.bytes())?;
        let above = self.beside(above);
        Ok(Some(Called { above, name }))
    }
    /// The folder that a folder is in. The root's is the root.
    pub fn parent<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Node<S>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::Parent, until)?;
        #[cfg(not(carrick_planted))]
        let _ = (at, me, until);
        let (_, folder) = self.folder()?;
        if self.nr == NodeNr::ROOT && wrong!(TheRootHasNoParent) {
            return Err(FileEnd::Damaged);
        }
        Ok(self.beside(folder.parent()))
    }
    /// The names in a folder behind `after`, until `each` breaks off. In the order of their bytes, without `.` and `..`.
    ///
    /// It may meet damage after `each` has taken some names. Those are good, so a caller gives them out first, and hears of
    /// the damage when it goes on from the last mark. It can't breathe: for a folder that may be large, `each` breaks off
    /// after some hundred names, and the caller breathes and goes on.
    pub fn list<H: MayWaitForever, B>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        after: Mark,
        until: Until,
        each: impl FnMut(&mut At<'_, H>, Listed<'_>) -> ControlFlow<B>,
    ) -> Result<ControlFlow<B>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::List, until)?;
        #[cfg(not(carrick_planted))]
        let _ = (me, until);
        self.list_now(at, after, each)
    }
    fn list_now<H: MayWaitForever, B>(
        &self,
        at: &mut At<'_, H>,
        after: Mark,
        mut each: impl FnMut(&mut At<'_, H>, Listed<'_>) -> ControlFlow<B>,
    ) -> Result<ControlFlow<B>, FileEnd> {
        let (image, folder) = self.folder()?;
        // An image's mark is how many names came before it. No folder has as many as the largest number.
        let mut place = u32::try_from(after.0).unwrap_or(u32::MAX);
        // So the order is looked at across two calls too.
        let mut before = match place.checked_sub(1).and_then(|last| folder.name(last)) {
            Some(last) if !wrong!(ACallForgetsTheOrder) => Some(image.name(last)?.0),
            Some(_) | None => None,
        };
        while let Some(nr) = folder.name(place) {
            let (name, to) = image.name(nr)?;
            if before.is_some_and(|before| before >= name) && !wrong!(AnyOrderWillDo) {
                return Err(FileEnd::Damaged);
            }
            let (node, what) = image.follow(self.nr, nr, to)?;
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
                return Ok(ControlFlow::Break(why));
            }
            before = Some(name);
        }
        Ok(ControlFlow::Continue(()))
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
        match self.reader()?.node(self.nr)?.1 {
            What::File(bytes) => Ok(MemObject::of_file(at, self.image, bytes)?),
            What::Folder(_) | What::Link(_) | What::Special => Err(FileEnd::OtherKind),
        }
    }
    /// Where a link leads. All of it: at least one byte and at most [`LONGEST_TARGET`](carrick_wire::image::LONGEST_TARGET),
    /// without a zero.
    pub fn target<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Bytes<S>, FileEnd> {
        #[cfg(carrick_planted)]
        crate::later::wait(at, me, crate::later::Op::Target, until)?;
        #[cfg(not(carrick_planted))]
        let _ = (me, until);
        let image = self.reader()?;
        let way = match image.node(self.nr)?.1 {
            What::Link(way) => image.bytes(Some(way))?,
            What::File(_) | What::Folder(_) | What::Special => return Err(FileEnd::OtherKind),
        };
        if way.contains(&0) && !wrong!(AZeroIsALetter) {
            return Err(FileEnd::Damaged);
        }
        Ok(Bytes::new(at, way)?)
    }
}
/// Nothing if that is behind the end.
///
/// Bare: a file's bytes, and a place in it.
fn behind(file: &'static [u8], from: u64) -> &'static [u8] {
    let rest = usize::try_from(from).ok().and_then(|from| file.get(from..));
    rest.unwrap_or_default()
}
