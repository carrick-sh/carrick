//! A packed image's tables, one record at a time.
use crate::{
    Asker, Asks, Attr, Can, ChangeEnd, Custody, Each, EntryNr, FileEnd, FileId, FileNr, Found,
    Frozen, Keeps, KeptRoom, Key, Kind, Lasts, Listed, ListedEnd, Look, Mark, MayWrite, ReadEnd,
    RowNr, SaysTimes, Sought, Takes, Times, Tree, TreeId, TreeSize, Which,
    tree::{self, ask_where_nobody_writes, without_holes},
};
use carrick_arch::Pages;
use carrick_mem::{Bytes, ImageBytes, MemObject, Ref, Sys};
use carrick_sync::{At, Current, PositionL, StreamL, Top, Until};
use carrick_wire::{
    Cursor, Record,
    image::{
        BadImage, Folder, Name, NameNr, NodeNr, PackedHead, PackedName, PackedNode, Piece, Tables,
        What,
    },
    must, wrong,
};
use core::{cmp::Ordering, ops::ControlFlow};

/// Something in the image makes no sense, or leads outside.
pub(crate) struct Damaged;

/// Nobody else looks into an image: `clippy.toml` says so.
///
/// Bare: what they mean, the format says.
#[expect(clippy::disallowed_methods, reason = "it's for this file")]
fn piece(image: &ImageBytes, at: Piece) -> Option<&'static [u8]> {
    image.piece(at)
}
/// An image, for as long as one question to it takes.
///
/// [`Tables`] sees whether a record makes sense by itself. What shows only to whoever goes from one to the next is seen here:
/// names that are out of order, and a name that leads to a folder which is somewhere else.
#[derive(Clone, Copy)]
pub(crate) struct Reader {
    image: ImageBytes,
    tables: Tables,
}
impl Reader {
    /// It looks at the head each time, so that a [`Node`](crate::Node) is four words and no more.
    pub fn new(image: ImageBytes) -> Result<Reader, BadImage> {
        let head = piece(&image, Piece::HEAD);
        let head = head.and_then(|head| Cursor::new(head).take::<PackedHead>());
        let head = head.ok_or(BadImage("the length"))?;
        let tables = head.tables(image.file_len())?;
        Ok(Reader { image, tables })
    }
    pub fn size(&self) -> TreeSize {
        TreeSize {
            bytes: self.image.file_len(),
            files: self
                .tables
                .nodes()
                .saturating_sub(wrong!(NobodyCountsTheRoot).into()),
            free: 0,
        }
    }
    /// Bare: a file's, or a name's that nobody has looked at yet.
    pub fn bytes(&self, at: Option<Piece>) -> Result<&'static [u8], Damaged> {
        let bytes = at.and_then(|at| piece(&self.image, at));
        if wrong!(ANumberIsTrusted) {
            return Ok(must(bytes, "an image has what it says"));
        }
        bytes.ok_or(Damaged)
    }
    fn record<T: Record>(&self, at: Option<Piece>) -> Result<T, Damaged> {
        Cursor::new(self.bytes(at)?).take().ok_or(Damaged)
    }
    pub fn node(&self, nr: NodeNr) -> Result<(PackedNode, What), Damaged> {
        let node = self.record(self.tables.node(nr))?;
        let what = self.tables.what(nr, &node).ok_or(Damaged)?;
        Ok((node, what))
    }
    /// A name, and whose it is.
    pub fn name(&self, nr: NameNr) -> Result<(Name<'static>, NodeNr), Damaged> {
        let name: PackedName = self.record(self.tables.name(nr))?;
        let text = Name::new(self.bytes(self.tables.text(&name))?);
        Ok((text.map_err(|_| Damaged)?, name.node()))
    }

    /// By halves, because names are sorted. If they aren't, it ends as always, and may miss one.
    pub fn find(
        &self,
        folder: Folder,
        wanted: Name<'_>,
    ) -> Result<Option<(NameNr, NodeNr)>, Damaged> {
        let (mut from, mut to) = (0, folder.len());
        if wrong!(ASearchMissesTheLastName) {
            to = to.saturating_sub(1)
        }
        while from < to {
            let middle = from.midpoint(to);
            let nr = folder.name(middle).ok_or(Damaged)?;
            let (name, node) = self.name(nr)?;
            match wanted.cmp(&name) {
                Ordering::Less => to = middle,
                Ordering::Equal => return Ok(Some((nr, node))),
                Ordering::Greater => from = middle.saturating_add(1),
            }
        }
        // Behind a folder's last name is the first one of another folder.
        if wrong!(ASearchGoesNextDoor) {
            let last = folder.name(folder.len().saturating_sub(1));
            if let Some(next) = last.and_then(NameNr::next) {
                let (name, node) = self.name(next)?;
                return Ok((name == wanted).then_some((next, node)));
            }
        }
        Ok(None)
    }
    /// What name number `name` in folder `above` leads to. A folder says itself where it is and what it's called. If that is
    /// something else, it isn't here, or it would be in two places, or even below itself.
    pub fn follow(
        &self,
        above: NodeNr,
        name: NameNr,
        to: NodeNr,
    ) -> Result<(PackedNode, What), Damaged> {
        let (node, what) = self.node(to)?;
        let here = match what {
            What::Folder(folder) => (folder.parent(), folder.own_name()) == (above, Some(name)),
            What::File(_) | What::Link(_) | What::Special => true,
        };
        if here || wrong!(AnyWayIsRight) {
            Ok((node, what))
        } else {
            Err(Damaged)
        }
    }
    /// The name at this place of a folder, behind `before`.
    ///
    /// Bare: a place in the folder.
    #[inline(never)]
    fn listed(
        &self,
        folder: NodeNr,
        entry: NameNr,
        place: u32,
        before: Option<Name<'_>>,
    ) -> Result<Listed<'static>, Damaged> {
        let (name, to) = self.name(entry)?;
        if before.is_some_and(|before| before >= name) && !wrong!(AnyOrderWillDo) {
            return Err(Damaged);
        }
        let (node, what) = self.follow(folder, entry, to)?;
        let mark = if wrong!(AMarkIsTheNameItself) {
            place
        } else {
            place.saturating_add(1)
        };
        Ok(Listed {
            name,
            nr: to.get().into(),
            kind: kind_of(what),
            owner: node.facts().owner,
            mark: Mark::at(mark.into()),
        })
    }
    /// The folder that `folder` is in, and what it's called there. `None` for the root. Whoever has a folder came through that
    /// one, by that name, and [`follow`](Reader::follow) compared them.
    pub fn above(&self, folder: Folder) -> Result<Option<(NodeNr, Name<'static>)>, Damaged> {
        let Some(name) = folder.own_name() else {
            return Ok(None);
        };
        Ok(Some((folder.parent(), self.name(name)?.0)))
    }
}

/// A packed image as a [`Tree`]. Its keys are numbers of nodes.
#[derive(Clone, Copy)]
pub(crate) struct Image(pub ImageBytes);
pub(crate) fn key(nr: NodeNr) -> Which {
    Which::Key(Key::row(RowNr::new(nr.get())))
}
/// Whoever looks it up in the image hears if it's none.
pub(crate) fn nr(of: &Which) -> NodeNr {
    NodeNr::of(of.key().row.get())
}
fn kind_of(what: What) -> Kind {
    match what {
        What::File(_) => Kind::File,
        What::Folder(_) => Kind::Folder,
        What::Link(_) => Kind::Link,
        What::Special => Kind::Special,
    }
}
impl Image {
    pub fn with_root(image: ImageBytes) -> Result<Image, BadImage> {
        match Reader::new(image)?.node(NodeNr::ROOT) {
            Ok((_, What::Folder(_))) => Ok(Image(image)),
            Ok((_, What::File(_) | What::Link(_) | What::Special)) | Err(Damaged) => {
                Err(BadImage("the root"))
            }
        }
    }
    pub fn same<S: Sys>(&self, other: &Image) -> bool {
        self.0.number::<S>() == other.0.number::<S>()
    }
    fn reader(&self) -> Result<Reader, Damaged> {
        // It was right when the root was made.
        Reader::new(self.0).map_err(|_| Damaged)
    }
    fn folder(&self, of: &Which) -> Result<(Reader, Folder), FileEnd> {
        let reader = self.reader()?;
        match reader.node(nr(of))?.1 {
            What::Folder(folder) => Ok((reader, folder)),
            What::File(_) | What::Link(_) | What::Special => Err(FileEnd::OtherKind),
        }
    }
}
impl<S: Sys> Tree<S> for Image {
    fn can(&self) -> Can {
        Can::READ
    }
    fn custody(&self) -> Custody {
        Custody::Frozen
    }
    fn frozen(&self) -> Option<&dyn Frozen<S>> {
        Some(self)
    }
    fn id(&self, of: &Which) -> FileId {
        FileId {
            tree: TreeId::new(self.0.number::<S>()),
            nr: nr(of).get().into(),
        }
    }
    fn lasts(&self, _: &Which) -> Lasts {
        Lasts::AsLongAsItsTree
    }
    fn space(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: Until,
    ) -> Result<TreeSize, FileEnd> {
        Ok(self.reader()?.size())
    }
    fn attr(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Attr, FileEnd> {
        let (node, what) = self.reader()?.node(nr(of))?;
        let facts = node.facts();
        Ok(Attr {
            id: Tree::<S>::id(self, of),
            kind: kind_of(what),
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
            times: Times::all(facts.modified),
            runnable: facts.runnable || wrong!(AnythingRuns),
            owner: facts.owner,
        })
    }
    fn pages(&self, _: &mut At<'_, PositionL>, _: &Which) -> Option<Pages> {
        None
    }
    fn alive(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: Asks,
    ) -> Result<(), FileEnd> {
        Ok(())
    }
    #[inline(never)]
    fn find(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        name: Name<'_>,
        _: Until,
    ) -> Result<Option<Which>, FileEnd> {
        let (reader, folder) = self.folder(of)?;
        let Some((name, to)) = reader.find(folder, name)? else {
            return Ok(None);
        };
        reader.follow(nr(of), name, to)?;
        Ok(Some(key(to)))
    }
    fn parent(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Which, FileEnd> {
        let (_, folder) = self.folder(of)?;
        if nr(of) == NodeNr::ROOT && wrong!(TheRootHasNoParent) {
            return Err(FileEnd::Damaged);
        }
        Ok(key(folder.parent()))
    }
    #[inline(never)]
    fn above(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd> {
        let (reader, folder) = self.folder(of)?;
        let Some((above, name)) = reader.above(folder)? else {
            return Ok(None);
        };
        Ok(Some((key(above), Bytes::new(at, name.bytes())?)))
    }
    /// In the order of their bytes.
    #[inline(never)]
    fn list(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        after: Mark,
        _: Until,
        each: &mut Each<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        let (reader, folder) = self.folder(of)?;
        // An image's mark is how many names came before it. No folder has as many as the largest number.
        let mut place = u32::try_from(after.get()).unwrap_or(u32::MAX);
        // So the order is looked at across two calls too.
        let mut before = match place.checked_sub(1).and_then(|last| folder.name(last)) {
            Some(last) if !wrong!(ACallForgetsTheOrder) => Some(reader.name(last)?.0),
            Some(_) | None => None,
        };
        while let Some(name) = folder.name(place) {
            let one = reader.listed(nr(of), name, place, before)?;
            place = place.saturating_add(1);
            before = Some(one.name);
            if let ControlFlow::Break(()) = each(at, one) {
                return Ok(ListedEnd::Break(()));
            }
        }
        Ok(ListedEnd::Done)
    }
    #[inline(never)]
    fn target(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Bytes<S>, FileEnd> {
        let reader = self.reader()?;
        let way = match reader.node(nr(of))?.1 {
            What::Link(way) => reader.bytes(Some(way))?,
            What::File(_) | What::Folder(_) | What::Special => return Err(FileEnd::OtherKind),
        };
        if way.contains(&0) && !wrong!(AZeroIsALetter) {
            return Err(FileEnd::Damaged);
        }
        Ok(Bytes::new(at, way)?)
    }
    fn wanted_soon(&self, at: &mut At<'_, Top>, of: &Which, from: u64, len: usize) {
        // Whatever is wrong with the file, the read says it.
        let Ok((_, What::File(file))) = self.reader().and_then(|all| all.node(nr(of))) else {
            return;
        };
        let left = file.piece().len().saturating_sub(from);
        let len = if wrong!(AReadWantsTheNextFileToo) {
            len
        } else {
            usize::try_from(left).map_or(len, |left| left.min(len))
        };
        self.0.wanted_soon::<S>(at, file, from, len)
    }
    /// Straight from where they are in the image.
    fn read(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        of: &Which,
        from: u64,
        to: &mut dyn Takes<S>,
        _: Until,
    ) -> Result<usize, ReadEnd> {
        let reader = self.reader().map_err(FileEnd::from)?;
        let file = match reader.node(nr(of)).map_err(FileEnd::from)?.1 {
            What::File(file) => file,
            What::Folder(_) if wrong!(AFolderReadsAsAnEmptyFile) => return Ok(0),
            What::Folder(_) | What::Link(_) | What::Special => {
                return Err(FileEnd::OtherKind.into());
            }
        };
        let all = reader.bytes(Some(file.piece())).map_err(FileEnd::from)?;
        let rest = behind(all, from);
        let wanted = to.left();
        let some = rest.get(..wanted).unwrap_or(rest);
        to.takes(at, me, some).map_err(ReadEnd::Memory)?;
        if wrong!(ReadGoesPastTheEnd) {
            return Ok(wanted);
        }
        Ok(some.len())
    }
    /// An image has all bytes of its files.
    fn finds(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        from: u64,
        sought: Sought,
        _: Until,
    ) -> Result<Option<u64>, FileEnd> {
        match self.reader()?.node(nr(of))?.1 {
            What::File(file) => Ok(without_holes(file.piece().len(), from, sought)),
            What::Folder(_) | What::Link(_) | What::Special => Err(FileEnd::OtherKind),
        }
    }
    /// Nobody ever does, nor keeps room here.
    fn for_writing(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: &SaysTimes<'_>,
        _: Until,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    fn keeps_room(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: (KeptRoom, &SaysTimes<'_>),
        _: Until,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    fn object(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        writes: MayWrite,
        _: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd> {
        let (_, what) = self
            .reader()
            .and_then(|all| all.node(nr(of)))
            .map_err(FileEnd::from)?;
        match (what, writes) {
            (What::File(bytes), MayWrite::No) => Ok(MemObject::of_file(at, self.0, bytes)?),
            (What::File(bytes), MayWrite::Yes) if wrong!(AnImageMayBeWritten) => {
                Ok(MemObject::of_file(at, self.0, bytes)?)
            }
            (What::File(_), MayWrite::Yes) => Err(ChangeEnd::ReadOnly),
            (What::Folder(_) | What::Link(_) | What::Special, _) => Err(FileEnd::OtherKind.into()),
        }
    }
    #[inline(never)]
    fn ask(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (what, _): (tree::What<'_>, Keeps),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        ask_where_nobody_writes(self, at, by, what, until, look)
    }
}
impl Image {
    /// A node's number has 32 bits. Any other is nobody's, and whoever looks that up hears it.
    fn numbered(&self, file: FileNr) -> Which {
        key(NodeNr::of(u32::try_from(file.0).unwrap_or(0)))
    }
}
/// A name's place in the table of names is its entry's number, and a node's place its file's.
impl<S: Sys> Frozen<S> for Image {
    fn which(&self, file: FileNr) -> Which {
        self.numbered(file)
    }
    fn free_numbers(&self) -> Found {
        // It was right when the root was made.
        let (nodes, names) =
            (self.reader()).map_or((0, 0), |all| (all.tables.nodes(), all.tables.names()));
        Found {
            entry: EntryNr(names.saturating_add(1)),
            file: FileNr(nodes.saturating_add(1)),
        }
    }
    #[inline(never)]
    fn entry(&self, folder: FileNr, name: Name<'_>) -> Result<Option<Found>, FileEnd> {
        let of = self.numbered(folder);
        let (reader, folder) = self.folder(&of)?;
        let Some((name, to)) = reader.find(folder, name)? else {
            return Ok(None);
        };
        reader.follow(nr(&of), name, to)?;
        let file = FileNr(to.get().into());
        let entry = if wrong!(AnEntryHasItsFilesNumber) {
            EntryNr(file.0)
        } else {
            EntryNr(name.get().into())
        };
        Ok(Some(Found { entry, file }))
    }
    fn called(&self, entry: EntryNr) -> Result<Name<'_>, FileEnd> {
        let nr = u32::try_from(entry.0).ok().and_then(NameNr::new);
        Ok(self.reader()?.name(nr.ok_or(Damaged)?)?.0)
    }
    fn folder_above(&self, folder: FileNr) -> Result<FileNr, FileEnd> {
        let (_, folder) = self.folder(&self.numbered(folder))?;
        Ok(FileNr(folder.parent().get().into()))
    }
    fn count(&self, folder: FileNr) -> Result<u64, FileEnd> {
        Ok(self.folder(&self.numbered(folder))?.1.len().into())
    }
}
/// Nothing if that is behind the end.
///
/// Bare: a file's bytes, and a place in it.
fn behind(file: &'static [u8], from: u64) -> &'static [u8] {
    let rest = usize::try_from(from).ok().and_then(|from| file.get(from..));
    rest.unwrap_or_default()
}
