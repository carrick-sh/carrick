//! A container's root: a layer over a tree that nobody changes (plan of 6.6 on #5819). Each container has its own, and together they have one tree below.
//!
//! **Files, folders and links can be made, moved and removed, a file can be written, and it can get other attributes and more names.** To make a file without a name
//! is still [`ChangeEnd::ReadOnly`]. Who has which name, and who keeps which file, is in `over.rs`.
//!
//! **Whoever finds a file keeps it from that same hold on,** and has it as [`Which::Held`]. Only the root, and what a list or a path to the top says, goes by number:
//! the one that the tree below has for a file, or a new one above all of those.
//!
//! **Everything that the tree below has to say comes before a hold,** and so does all memory. Only [`Frozen`] is asked in one.
use crate::{
    Asker, Asks, Attr, Can, ChangeEnd, Custody, Each, EntryNr, FileEnd, FileId, FileNr, Found,
    Frozen, Held, Keeps, Key, Kind, Lasts, Link, Listed, ListedEnd, Look, LookAtChange, LookAtCut,
    LookAtMove, Made, Makes, Mapped, Mark, MayWrite, Move, Name, Named, New, NewKind, NewTimes,
    Node, ReadEnd, Removes, RowNr, SameNames, SaysTimes, SeenCut, Source, Stamps, Takes,
    TakesNotes, Tree, TreeId, TreeSize, What, Which, Whose, WriteEnd, WriteTo, Written,
    memory::{
        FEW, ItsBytes, LISTS, LongName, One, Wanted, bytes_of, cuts, free, reads, way_to, writes,
    },
    names::{Begins, Inside, NO_ENTRY, Was, Way},
    node::APage,
    over::{
        self, Aim, Before, Below, Came, Has, ListsBelow, Moves, Names, Over, Parts, Place,
        Removals, Sets, Wants,
    },
    wrong,
};
use carrick_arch::Pages;
use carrick_kernel::{Secret, parts::Portions};
use carrick_mem::{
    AccessError, Array, Bytes, Maps, MemObject, Pool, Pooled, Purse, Ref, Sys, TakeError, Tally,
    TreeRoom, as_dyn,
};
use carrick_sync::{
    At, Current, Drain, Ended, MayAllocate, NameL, PagesL, PositionL, SizeL, StreamL, Top, Until,
};
use carrick_wire::{Racy, Ticks, check, must};
use core::{any::Any, num::NonZeroU64, ops::ControlFlow};

/// The root of the tree below. Only that tree is asked for.
struct Under<S: Sys>(Node<S>);
impl<S: Sys> Under<S> {
    fn frozen(&self) -> &dyn Frozen<S> {
        must(self.0.frozen(), "a layer lies over what never changes")
    }
}
impl<S: Sys> over::ItsBytes for Inside<S> {
    fn length_at_a_glance(&self) -> u64 {
        match self {
            Inside::Nothing => 0,
            Inside::Bytes(bytes) => bytes.length_at_a_glance(),
            Inside::Way(_) if wrong!(ANewLinkHasNoSize) => 0,
            Inside::Way(way) => way.way.len() as u64,
        }
    }
    fn mapped(&self) -> Mapped {
        match self {
            Inside::Bytes(_) if wrong!(NobodyMapsALayersFile) => Mapped::No,
            Inside::Bytes(bytes) if bytes.is_mapped() == Maps::Somebody => Mapped::Yes,
            Inside::Bytes(_) | Inside::Nothing | Inside::Way(_) => Mapped::No,
        }
    }
    fn last_touch(&self) -> Ticks {
        match self {
            Inside::Bytes(bytes) => bytes.last_touch(),
            Inside::Nothing | Inside::Way(_) => Ticks(0),
        }
    }
}
/// Only a file can be read, written, cut and mapped.
fn object_of<S: Sys>(inside: Inside<S>) -> Result<Ref<MemObject<S>>, FileEnd> {
    match inside {
        Inside::Bytes(bytes) => Ok(bytes),
        Inside::Nothing | Inside::Way(_) => Err(FileEnd::OtherKind),
    }
}
impl<S: Sys> Below for Under<S> {
    type Bytes = Inside<S>;
    fn free_numbers(&self) -> Found {
        self.frozen().free_numbers()
    }
    fn count(&self, folder: FileNr) -> Result<u64, FileEnd> {
        self.frozen().count(folder)
    }
    fn folder_above(&self, folder: FileNr) -> Result<FileNr, FileEnd> {
        self.frozen().folder_above(folder)
    }
    fn called(&self, entry: EntryNr) -> Option<Name<'_>> {
        self.frozen().called(entry).ok()
    }
}
type Keeper<S> = over::Keeper<LongName<S>, Under<S>, S>;
type ItsNames<S> = Over<LongName<S>, Under<S>, S>;
impl<S: Sys> Held for Keeper<S> {}

/// What a layer begins with.
pub struct NewLayer<S: Sys> {
    /// No other tree of this machine has it. Files of two containers are never the same, also over one image.
    pub id: TreeId,
    /// Who pays for all that somebody changes, and for each file that somebody keeps. The layer itself counts for nobody: it has a few hundred bytes, as
    /// each container does.
    pub by: Ref<Tally<S>>,
    /// The machine's own, or somebody could choose names that make each look-up long.
    pub secret: Secret,
}
/// Why there is no layer.
#[derive(Debug)]
pub enum NoLayer {
    /// What should lie below [can change](Custody), or [can do](Can) something that a layer doesn't pass on.
    NotFrozen,
    Memory(TakeError),
}
impl From<TakeError> for NoLayer {
    fn from(why: TakeError) -> NoLayer {
        NoLayer::Memory(why)
    }
}
/// Where layers and all that belongs to them come from. A kernel has one.
pub struct Layers<S: Sys> {
    layers: Pool<Layer<S>>,
    names: Pool<Portions<ItsNames<S>, S>>,
    parts: Parts<LongName<S>, Under<S>, S>,
    called: Pool<ItsBytes<S>>,
    ways: Pool<Way<S>>,
    purses: Pool<Purse<S>>,
}
impl<S: Sys> Layers<S> {
    /// What counts for each file that somebody keeps.
    ///
    /// Bare: bytes, of theirs and of the file's record.
    pub const AN_OPEN_FILE: [usize; 2] = Keeper::<S>::SIZES;
    /// What counts for a new file, a new folder, a name of the image that has gone, and a removal that may come later: `Over::SIZES`.
    ///
    /// Bare: bytes.
    pub const RECORDS: [usize; 4] = ItsNames::<S>::SIZES;
    /// What counts for one more name of a file, beside [what each name has](Self::A_NAME).
    ///
    /// Bare: bytes.
    pub const A_SECOND_NAME: usize = ItsNames::<S>::A_NAME;
    /// What counts for a name beside its own bytes.
    ///
    /// Bare: bytes.
    pub const A_NAME: usize = size_of::<ItsBytes<S>>();
    #[expect(clippy::new_without_default, reason = "it's made once, in a `static`")]
    pub const fn new() -> Self {
        Layers {
            layers: Pool::new::<S>(),
            names: Pool::new::<S>(),
            parts: Parts::new(),
            called: Pool::new::<S>(),
            ways: Pool::new::<S>(),
            purses: Pool::new::<S>(),
        }
    }
    /// A new layer over the tree with this root. This is its own root.
    pub fn over<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        below: &Node<S>,
        new: NewLayer<S>,
    ) -> Result<Node<S>, NoLayer> {
        let stays = (below.custody(), below.can()) == (Custody::Frozen, Can::READ);
        if !stays || below.frozen().is_none() {
            if wrong!(ALayerLiesOverAnything) {
                return Ok(below.clone());
            }
            return Err(NoLayer::NotFrozen);
        }
        // Nobody has set a limit for it, but all files in memory together have one.
        let room = TreeRoom::new(at, None)?;
        let purse = Ref::new(at, &self.purses, Purse::new(new.by.clone()))?;
        let (names, root) = self.names(at, new.id, below, purse.clone())?;
        let layer = Layer {
            id: new.id,
            names,
            called: &self.called,
            ways: &self.ways,
            purse,
            room,
            by: new.by,
            secret: new.secret,
        };
        let layer = Ref::new(at, &self.layers, layer)?;
        Ok(Node::of(as_dyn!(layer, dyn Tree<S>), key(root)))
    }
    /// In a function of its own, so that the names are on no stack while the layer is made around them.
    #[inline(never)]
    #[expect(clippy::type_complexity, reason = "one caller takes it apart")]
    fn names<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        id: TreeId,
        below: &Node<S>,
        purse: Ref<Purse<S>>,
    ) -> Result<(Names<LongName<S>, Under<S>, S>, FileNr), TakeError> {
        let root = FileNr(below.id().nr);
        let names = Over::new(id, Under(below.clone()), &self.parts, purse, FEW);
        Ok((Ref::new(at, &self.names, Portions::new(names))?, root))
    }
}

/// It ends with its last mount and its last open file.
struct Layer<S: Sys> {
    id: TreeId,
    names: Names<LongName<S>, Under<S>, S>,
    called: &'static Pool<ItsBytes<S>>,
    ways: &'static Pool<Way<S>>,
    purse: Ref<Purse<S>>,
    /// The pages of its files.
    room: Ref<TreeRoom<S>>,
    /// Whose memory those are.
    by: Ref<Tally<S>>,
    secret: Secret,
}
impl<S: Sys> Pooled for Layer<S> {
    /// However much has been changed in it, that goes in parts.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        Portions::ends(self.names.clone(), at)
    }
}
/// What somebody has who knows only a file's number. It's the same for one from below and for a new one.
fn key(file: FileNr) -> Which {
    let nr = must(NonZeroU64::new(file.0), "a file has a number");
    Which::Key(Key::new(RowNr::new(0), Some(Named::new(0, nr)), None))
}
/// What somebody has who keeps a file. `None` for a number.
fn keeper<S: Sys>(of: &Which) -> Option<(EntryNr, &Keeper<S>)> {
    match of {
        Which::Key(_) => None,
        Which::Held(entry, held) => {
            let held: &dyn Any = &**held;
            Some((*entry, must(held.downcast_ref(), "a file of this layer")))
        }
    }
}
fn nr<S: Sys>(of: &Which) -> FileNr {
    match keeper::<S>(of) {
        Some((_, keeper)) => keeper.file(),
        None => {
            let named = must(of.key().of(), "a file of this layer");
            FileNr(named.birth().get())
        }
    }
}
fn has(of: &Which) -> Has {
    match of {
        Which::Key(_) => Has::ItsNumber,
        Which::Held(..) => Has::TheFile,
    }
}
/// How long a file will be, and who looks at that.
///
/// Bare: a file's length in bytes.
type CutTo<'a, 'b> = (u64, &'a mut LookAtCut<'b>);
/// How it begins, and the bytes of a file.
type NewNode<'a, S> = (&'a mut Begins, Option<Inside<S>>);
/// A name in a folder, and what the tree below says of both.
struct Asked<'a> {
    folder: FileNr,
    name: Wanted<'a>,
    its: Option<Attr>,
    below: Option<Before>,
}
impl<'a> Asked<'a> {
    fn place<S: Sys>(&self) -> Place<'_, LongName<S>> {
        Place {
            folder: self.folder,
            its: self.its.as_ref(),
            name: self.name,
            below: self.below.as_ref(),
        }
    }
}
/// Who wants to change something hears of a folder that is none in the words for that.
fn as_a_change(why: FileEnd) -> ChangeEnd {
    if matches!(why, FileEnd::OtherKind) {
        ChangeEnd::NoFolder
    } else {
        why.into()
    }
}
impl<S: Sys> Layer<S> {
    fn below(&self) -> &dyn Frozen<S> {
        self.names.below().frozen()
    }
    /// What the tree below calls a file. `None` for one of the layer's own.
    fn is_below(&self, file: FileNr) -> Option<Which> {
        let below = self.below();
        (file < below.free_numbers().file).then(|| below.which(file))
    }
    /// It's the same file, and in another tree.
    fn ours(&self, id: FileId) -> FileId {
        if wrong!(ALayerHasItsImagesNumber) {
            return id;
        }
        FileId {
            tree: self.id,
            ..id
        }
    }
    fn wanted<'a>(&self, name: Name<'a>) -> Wanted<'a> {
        Wanted::new((&self.secret, SameNames::Bytes), name)
    }
    fn name(&self, at: &mut At<'_, PositionL>, name: Wanted<'_>) -> Result<LongName<S>, TakeError> {
        LongName::new(at, self.called, &self.purse, (name, SameNames::Bytes))
    }
    /// What the tree below says of a file. `None` for one of the layer's own.
    #[inline(never)]
    fn attr_below(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        file: FileNr,
        until: Until,
    ) -> Result<Option<Attr>, FileEnd> {
        let Some(which) = self.is_below(file) else {
            return Ok(None);
        };
        let mut attr = self.below().attr(at, by, &which, until)?;
        attr.id = self.ours(attr.id);
        Ok(Some(attr))
    }
    #[inline(never)]
    fn asks<'a>(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (folder, name): (FileNr, Name<'a>),
        until: Until,
    ) -> Result<Asked<'a>, FileEnd> {
        let its = self.attr_below(at, by, folder, until)?;
        let found = match its {
            Some(_) => self.below().entry(folder, name)?,
            None => None,
        };
        let below = match found {
            Some(Found { entry, file }) => {
                let attr = self.attr_below(at, by, file, until)?;
                attr.map(|attr| Before { entry, attr })
            }
            None => None,
        };
        Ok(Asked {
            folder,
            name: self.wanted(name),
            its,
            below,
        })
    }
    /// The same for whoever wants to change something, in the words for that.
    #[inline(never)]
    fn asks_to_change<'a>(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        place: (FileNr, Name<'a>),
        until: Until,
    ) -> Result<Asked<'a>, ChangeEnd> {
        self.asks(at, by, place, until).map_err(as_a_change)
    }
    /// What the tree below says of the entry by which something was opened. `None` if it's one of the layer's own, which needs nothing from below.
    fn asks_entry(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Option<Asked<'_>>, FileEnd> {
        let Some((entry, keeper)) = keeper::<S>(of) else {
            return Ok(None);
        };
        let Some(folder) = keeper.folder else {
            return Ok(None);
        };
        if entry >= self.below().free_numbers().entry {
            return Ok(None);
        }
        let name = self.below().called(entry)?;
        self.asks(at, by, (folder, name), until).map(Some)
    }
    /// `None` if the tree below says it.
    #[inline(never)]
    fn above_one_of_its_own(
        &self,
        at: &mut At<'_, PositionL>,
        folder: FileNr,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd> {
        let Some((above, name)) = self.names.called(at, folder)? else {
            return Ok(None);
        };
        Ok(Some((key(above), Bytes::new(at, name.name().bytes())?)))
    }
    #[inline(never)]
    fn above_a_folder(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: FileNr,
        until: Until,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd> {
        match self.above_one_of_its_own(at, folder) {
            Ok(None) => self.above_as_below(at, by, folder, until),
            above => above,
        }
    }
    /// What the tree below says of it.
    #[inline(never)]
    fn above_as_below(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: FileNr,
        until: Until,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd> {
        let which = must(self.is_below(folder), "the layer knows where its own are");
        let above = self.below().above(at, by, &which, until)?;
        Ok(above.map(|(which, name)| (key(FileNr(self.below().id(&which).nr)), name)))
    }
    /// Where the entry is by which a file was opened. Whoever knows only its number has none.
    #[inline(never)]
    fn above_an_entry(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<(Which, Bytes<S>), FileEnd> {
        let entry = keeper::<S>(of).map_or(NO_ENTRY, |(entry, _)| entry);
        if entry == NO_ENTRY {
            return Err(FileEnd::OtherKind);
        }
        let (folder, name) = self.entry_is_at(at, by, (of, entry), until)?;
        let name = match &name {
            Some(name) => name.name(),
            None => self.below().called(entry)?,
        };
        Ok((key(folder), Bytes::new(at, name.bytes())?))
    }
    #[inline(never)]
    fn entry_is_at(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (of, entry): (&Which, EntryNr),
        until: Until,
    ) -> Result<(FileNr, Option<LongName<S>>), FileEnd> {
        let asked = self.asks_entry(at, by, of, until)?;
        let below = asked.as_ref().map(Asked::place);
        self.names.entry_is_at(at, &Aim::Entry(entry, below))
    }
    /// Who pays for the pages of its files.
    fn whose(&self) -> Option<&Ref<Tally<S>>> {
        Some(&self.by).filter(|_| !wrong!(ALayersBytesCountForNobody))
    }
    /// The file has bytes of its own afterwards. If somebody has to copy it, they do to the copy what the cut says.
    #[inline(never)]
    fn gets_its_own(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (of, mut cut): (&Which, Option<CutTo<'_, '_>>),
        times: (Sets, &SaysTimes<'_>),
        until: Until,
    ) -> Result<Came<Inside<S>>, ChangeEnd> {
        let (_, keeper) = must(keeper::<S>(of), "whoever changes a file has it open");
        let file = keeper.file();
        let below = self.attr_below(at, by, file, until)?;
        if let Some(below) = &below
            && below.kind != Kind::File
        {
            return Err(FileEnd::OtherKind.into());
        }
        let copies = &mut |at: &mut At<'_, NameL>| {
            // A new file has its bytes from its first day. So this is a new folder or a new link.
            let (Some(which), Some(below)) = (self.is_below(file), &below) else {
                return Err(FileEnd::OtherKind.into());
            };
            let its = (&which, below.size);
            let copy = self.copies(at, by.me, its, cut.as_mut(), until)?;
            Ok::<_, ChangeEnd>(Inside::Bytes(copy))
        };
        let its = (file, below.as_ref());
        (self.names).gets_its_own(at, by.me, its, times, until, copies)
    }
    /// The file as the tree below has it, in an object that nobody else knows. If that fails, all of it goes, and so does its room. It takes the room page by
    /// page, as a write does.
    #[inline(never)]
    fn copies(
        &self,
        at: &mut At<'_, NameL>,
        me: &Current<'_, S>,
        (which, size): (&Which, u64),
        cut: Option<&mut CutTo<'_, '_>>,
        until: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd> {
        let bytes = MemObject::of_bytes(at, self.room.clone(), self.whose())?;
        let stays = match &cut {
            Some((to, _)) if !wrong!(ACutCopiesAll) => size.min(*to),
            Some(_) | None => size,
        };
        self.fills(at, me, (&bytes, which, stays), until)?;
        if let Some((to, look)) = cut {
            // Whoever looks sees how long the file is, and nobody can have mapped what nobody else knows.
            let looks =
                &mut |at: &mut At<'_, PagesL>, seen| look(at, SeenCut { from: size, ..seen });
            // Its times come with the bytes.
            cuts(
                &bytes,
                at,
                me,
                (*to, &NewTimes::default),
                until,
                looks,
                &|_, _| (),
            )?;
        }
        Ok(bytes)
    }
    /// Bare: a file's length in bytes.
    #[inline(never)]
    fn fills(
        &self,
        at: &mut At<'_, NameL>,
        me: &Current<'_, S>,
        (bytes, which, size): (&MemObject<S>, &Which, u64),
        until: Until,
    ) -> Result<(), ChangeEnd> {
        let mut place = 0_u64;
        let mut ended = Ok(());
        let gives = &mut |at: &mut At<'_, StreamL>, me: &Current<'_, S>, to: &Racy<'_>| {
            let mut into = APage { to, done: 0 };
            let read = self.below().read(at, me, which, place, &mut into, until);
            place = place.saturating_add(into.done as u64);
            let end = match read {
                // The tree below has less than it says.
                Ok(_) if into.done < to.len() && !(into.done > 0 && wrong!(HalfAPageIsAPage)) => {
                    if wrong!(AFileThatIsTooShortEndsInZeros) {
                        into.done = to.len();
                    } else {
                        ended = Err(FileEnd::Damaged);
                    }
                    Ok(())
                }
                Ok(_) => Ok(()),
                Err(ReadEnd::Memory(why)) => Err(why),
                Err(ReadEnd::File(why)) => {
                    if wrong!(ACopyLosesAReadError) {
                        into.done = to.len();
                    } else {
                        ended = Err(why);
                    }
                    Ok(())
                }
            };
            (into.done, end)
        };
        let all = usize::try_from(size).map_err(|_| ChangeEnd::NoRoom)?;
        let to = (carrick_mem::WriteAt::End, size, all);
        let written = bytes.turn(at, me, until, |turn, at| {
            turn.writes(&mut at.lend(), me, to, &mut |_| (), gives)
        });
        let written = written.unwrap_or_else(|why| Err(why.into()));
        ended?;
        let why = match written {
            Ok(written) if written.count == all || wrong!(AShortCopyIsACopy) => return Ok(()),
            // It ends early for a kill, or for want of room.
            Ok(_) => match me.word().alive() {
                Err(why) if !wrong!(AKillInACopyIsNoRoom) => {
                    FileEnd::Ended(Ended::Killed(why)).into()
                }
                Err(_) | Ok(()) => ChangeEnd::NoRoom,
            },
            Err(carrick_mem::WriteEnd::NoRoom) => ChangeEnd::NoRoom,
            Err(carrick_mem::WriteEnd::TooLarge) => ChangeEnd::TooLarge,
            Err(carrick_mem::WriteEnd::Ended(why)) => FileEnd::Ended(why).into(),
            Err(carrick_mem::WriteEnd::Memory(AccessError::Killed(why))) => {
                FileEnd::Ended(Ended::Killed(why)).into()
            }
            Err(carrick_mem::WriteEnd::Memory(
                AccessError::NoMemory | AccessError::Fault { .. },
            )) => FileEnd::NoMemory.into(),
        };
        Err(why)
    }
    /// For a removal at a drain point.
    #[inline(never)]
    fn removal(
        &self,
        at: &mut At<'_, PositionL>,
        asked: &Asked<'_>,
        keeps: Keeps,
    ) -> Result<Removals<LongName<S>, Under<S>, S>, TakeError> {
        match keeps {
            Keeps::File => Ok(Array::new()),
            Keeps::FileAndName => {
                let name = self.name(at, asked.name)?;
                Over::removal(&self.names, at, &asked.place(), name)
            }
        }
    }
    #[inline(never)]
    fn asks_by_name(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (place, keeps): ((FileNr, Name<'_>), Keeps),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        // As in `asks_open`.
        let asked = self.asks_to_change(at, by, place, until);
        let asked = match asked {
            Ok(ref asked) => asked,
            Err(why) => return Err(why),
        };
        let needs = self.removal(at, asked, keeps)?;
        let wants = Wants::Name(asked.place());
        let (entry, keeper) = Over::ask(&self.names, at, &wants, by.whose, look)?;
        keeper.removes_later(at, entry, needs);
        Ok(which(entry, keeper))
    }
    /// What something new has in it on its first day.
    #[inline(never)]
    fn inside(
        &self,
        at: &mut At<'_, PositionL>,
        kind: NewKind<'_>,
    ) -> Result<Option<Inside<S>>, ChangeEnd> {
        Ok(match kind {
            NewKind::File => {
                let bytes = MemObject::of_bytes(at, self.room.clone(), self.whose())?;
                Some(Inside::Bytes(bytes))
            }
            NewKind::Link(way) => Some(way_to(at, (self.ways, &self.purse), way)?),
            NewKind::Folder | NewKind::Special => None,
        })
    }
    #[inline(never)]
    fn makes(
        &self,
        at: &mut At<'_, PositionL>,
        asked: &Asked<'_>,
        (begins, whose): (NewNode<'_, S>, Whose),
        look: &mut Look<'_>,
    ) -> Result<Made<Which>, ChangeEnd> {
        let new = (self.name(at, asked.name)?, begins, whose);
        let (was, entry, keeper) = Over::make(&self.names, at, &asked.place(), new, look)?;
        let is = which(entry, keeper);
        Ok(match was {
            Was::Made => Made::New(is),
            Was::There => Made::There(is),
        })
    }
    #[inline(never)]
    fn removes_open(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        (stamps, until): (Stamps, Until),
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let asked = self.asks_entry(at, by, of, until)?;
        let what = (What::Opened(of), asked.as_ref());
        self.removes(at, what, (stamps, by.whose), look)
    }
    #[inline(never)]
    fn removes(
        &self,
        at: &mut At<'_, PositionL>,
        (what, asked): (What<'_>, Option<&Asked<'_>>),
        stamps: (Stamps, Whose),
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let mut needs = match asked {
            Some(asked) => self.removal(at, asked, Keeps::FileAndName)?,
            None => Array::new(),
        };
        let aim = aimed::<S>(what, asked)?;
        let rooms = needs.first_mut().map(|it| &mut it.rooms);
        (self.names).remove(at, &aim, rooms, stamps, look)
    }
    /// Somebody knows its number, and keeps it from now on.
    #[inline(never)]
    fn asks_by_number(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        file: FileNr,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        let below = self.attr_below(at, by, file, until)?;
        let wants = Wants::Looked(file, below.as_ref());
        let (entry, keeper) = Over::ask(&self.names, at, &wants, by.whose, look)?;
        Ok(which(entry, keeper))
    }
    /// They keep it already, and see the entry by which they opened it, as long as that is there.
    #[inline(never)]
    fn asks_open(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (of, keeps): (&Which, Keeps),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let Some((entry, keeper)) = keeper::<S>(of) else {
            return Ok(());
        };
        // It's large, and a `?` would have a copy of its own here (#6012).
        let asked = self.asks_entry(at, by, of, until);
        let asked = match asked {
            Ok(ref asked) => asked.as_ref(),
            Err(why) => return Err(why.into()),
        };
        let needs = match asked {
            Some(asked) => self.removal(at, asked, keeps)?,
            None => Array::new(),
        };
        self.looks_at_open(at, by, (entry, keeper, asked), until, look)?;
        keeper.removes_later(at, entry, needs);
        Ok(())
    }
    #[inline(never)]
    fn looks_at_open(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (entry, keeper, asked): (EntryNr, &Keeper<S>, Option<&Asked<'_>>),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let file = keeper.file();
        let below = self.attr_below(at, by, file, until)?;
        let aim = Aim::Entry(entry, asked.map(Asked::place::<S>));
        (self.names).ask_open(at, (file, below.as_ref()), &aim, by.whose, look)
    }
    /// The same, and they say what becomes of the attributes.
    #[inline(never)]
    fn changes(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (of, asked): (&Which, Option<&Asked<'_>>),
        until: Until,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        let (entry, keeper) = must(keeper::<S>(of), "whoever changes a file has it open");
        let file = keeper.file();
        let below = self.attr_below(at, by, file, until)?;
        let aim = Aim::Entry(entry, asked.map(Asked::place::<S>));
        (self.names).change(at, (file, below.as_ref()), &aim, by.whose, look)
    }
    #[inline(never)]
    fn links(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (file, asked): (FileNr, &Asked<'_>),
        stamps: Stamps,
        until: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let below = self.attr_below(at, by, file, until)?;
        let what = (self.name(at, asked.name)?, stamps, by.whose);
        let its = (file, below.as_ref());
        (self.names).link(at, &asked.place(), its, what, look)
    }
    /// What the tree below says of the name that moves. `None` if it has nothing to say.
    #[inline(never)]
    fn asks_what_moves<'a>(
        &'a self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        from: What<'a>,
        until: Until,
    ) -> Result<Option<Asked<'a>>, ChangeEnd> {
        match from {
            What::Name(folder, name) => {
                let asked = self.asks_to_change(at, by, (nr::<S>(folder), name), until);
                asked.map(Some)
            }
            What::Opened(of) => self.asks_entry(at, by, of, until).map_err(ChangeEnd::from),
        }
    }
    /// `old` is what the tree below says of the old name, if that has to say anything, and `new` of the new one.
    #[inline(never)]
    fn renames(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        what: Move<'_>,
        (old, new): (Option<&Asked<'_>>, &Asked<'_>),
        until: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let needs = match old {
            Some(old) => self.removal(at, old, Keeps::FileAndName)?,
            None => Array::new(),
        };
        let moves = Moves {
            from: aimed::<S>(what.from, old)?,
            to: new.place(),
            there: what.there,
            stamps: what.stamps,
            whose: by.whose,
        };
        let needs = (needs, self.name(at, new.name)?);
        Over::rename(&self.names, at, by.me, &moves, needs, until, look)
    }
    /// What one hold of a list finds, and where to go on.
    #[inline(never)]
    fn some(
        &self,
        at: &mut At<'_, PositionL>,
        whose: Whose,
        (of, after): (FileNr, Mark),
        to: &mut [Option<One<S>>; LISTS],
    ) -> Result<Option<Mark>, FileEnd> {
        let mut free = to.iter_mut();
        self.names.list(at, of, after, whose, &mut |one| {
            let place = must(free.next(), "a hold lists no more than it may");
            *place = Some(One {
                name: one.name.clone(),
                attr: (one.file.0, one.kind, one.owner),
                mark: one.mark,
            })
        })
    }
    /// The names that the tree below has here, but for those that have gone.
    #[inline(never)]
    fn list_below(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (folder, which, after): (FileNr, &Which, Mark),
        until: Until,
        each: &mut Each<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        let mut ended = Ok(());
        let mut passed = 0_usize;
        let one_more = &mut |at: &mut At<'_, PositionL>, one: Listed<'_>| {
            let place = (folder, self.wanted(one.name));
            match (self.names).lists_below(at, place, FileNr(one.nr), by.whose) {
                Ok(Some(ListsBelow { file, its })) => {
                    let (kind, owner) = its.unwrap_or((one.kind, one.owner));
                    let nr = file.0;
                    let one = Listed {
                        nr,
                        kind,
                        owner,
                        ..one
                    };
                    return each(at, one);
                }
                Ok(None) => {}
                Err(why) => {
                    ended = Err(why);
                    return ControlFlow::Break(());
                }
            }
            // Nobody hears of these, and there may be very many.
            passed = passed.saturating_add(1);
            if passed.is_multiple_of(FEW.climbs) {
                S::pauses_in_a_wait(&mut at.lend());
                if let Err(why) = by.me.word().alive()
                    && !wrong!(AListOverGoneNamesIsDeaf)
                {
                    ended = Err(TakeError::Killed(why).into());
                    return ControlFlow::Break(());
                }
            }
            ControlFlow::Continue(())
        };
        let end = (self.below()).list(at, by, which, after, until, one_more)?;
        ended?;
        Ok(end)
    }
}
/// Which entry somebody means.
fn aimed<'a, S: Sys>(
    what: What<'_>,
    asked: Option<&'a Asked<'_>>,
) -> Result<Aim<'a, LongName<S>>, ChangeEnd> {
    let place = asked.map(Asked::place::<S>);
    match (what, place) {
        (What::Name(..), Some(place)) => Ok(Aim::Name(place)),
        (What::Name(..), None) => Err(ChangeEnd::Missing),
        (What::Opened(of), place) => {
            let entry = keeper::<S>(of).map_or(NO_ENTRY, |(entry, _)| entry);
            Ok(Aim::Entry(entry, place))
        }
    }
}
fn which<S: Sys>(entry: EntryNr, keeper: Ref<Keeper<S>>) -> Which {
    Which::Held(entry, as_dyn!(keeper, dyn Held))
}
impl<S: Sys> Tree<S> for Layer<S> {
    fn can(&self) -> Can {
        Can {
            notes: TakesNotes::Yes,
            makes: Makes {
                files: true,
                folders: true,
                links: true,
                special: true,
                ..Makes::NOTHING
            },
            removes_now: Removes::Yes,
            ..Can::READ
        }
    }
    fn custody(&self) -> Custody {
        Custody::Owned
    }
    fn id(&self, of: &Which) -> FileId {
        let file = nr::<S>(of);
        let tree = match self.is_below(file) {
            Some(which) if wrong!(ALayerHasItsImagesNumber) => self.below().id(&which).tree,
            Some(_) | None => self.id,
        };
        FileId { tree, nr: file.0 }
    }
    fn lasts(&self, _: &Which) -> Lasts {
        Lasts::AsLongAsItsTree
    }
    fn space(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<TreeSize, FileEnd> {
        let mut size = self.below().space(at, by, until)?;
        let (made, lost) = self.names.files(at);
        size.files = size.files.saturating_add(made).saturating_sub(lost);
        let taken = bytes_of(self.room.taken());
        if !wrong!(ALayersSizeIsItsImages) {
            size.bytes = size.bytes.saturating_add(taken);
        }
        size.free = free::<S>(at, Pages(usize::MAX));
        Ok(size)
    }
    fn attr(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Attr, FileEnd> {
        let file = nr::<S>(of);
        let below = self.attr_below(at, by, file, until)?;
        (self.names).attr(at, (file, has(of)), below.as_ref(), by.whose)
    }
    fn alive(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Asks,
    ) -> Result<(), FileEnd> {
        match of {
            Which::Held(..) => Ok(()),
            Which::Key(_) => self.names.is_there(at, nr::<S>(of)),
        }
    }
    fn find(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        folder: &Which,
        name: Name<'_>,
        _: Until,
    ) -> Result<Option<Which>, FileEnd> {
        let folder = nr::<S>(folder);
        let below = match self.is_below(folder) {
            Some(_) => self.below().entry(folder, name)?,
            None => None,
        };
        let found = Over::find(&self.names, at, folder, self.wanted(name), below)?;
        Ok(found.map(|(entry, keeper)| {
            if wrong!(AWalkFindsOnlyANumber) {
                return key(keeper.file());
            }
            which(entry, keeper)
        }))
    }
    fn parent(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Which, FileEnd> {
        let folder = nr::<S>(of);
        // Before the hold, because the tree below may have to wait for its host.
        let below = (self.is_below(folder)).map(|_| self.below().folder_above(folder));
        let above = Over::above(&self.names, at, (folder, has(of)), below)?;
        Ok(which(NO_ENTRY, above))
    }
    fn above(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd> {
        match self.above_a_folder(at, by, nr::<S>(of), until) {
            Err(FileEnd::OtherKind) if !wrong!(AnOpenFileInALayerHasNoName) => {
                self.above_an_entry(at, by, of, until).map(Some)
            }
            above => above,
        }
    }
    fn list(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        mut after: Mark,
        until: Until,
        each: &mut Each<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        let folder = nr::<S>(of);
        if after < Mark::SECOND_HALF
            && let Some(which) = self.is_below(folder)
            && let ListedEnd::Break(()) =
                self.list_below(at, by, (folder, &which, after), until, each)?
        {
            return Ok(ListedEnd::Break(()));
        }
        let mut some = [const { None }; LISTS];
        loop {
            let next = self.some(at, by.whose, (folder, after), &mut some)?;
            for one in &mut some {
                if let Some(one) = one.take()
                    && let ControlFlow::Break(()) = one.goes_to(at, each)
                {
                    return Ok(ListedEnd::Break(()));
                }
            }
            match next {
                Some(next) => after = next,
                None => return Ok(ListedEnd::Done),
            }
        }
    }
    fn last_mark(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        folder: &Which,
        _: Until,
    ) -> Result<Mark, FileEnd> {
        self.names.last_mark(at, nr::<S>(folder))
    }
    fn target(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Bytes<S>, FileEnd> {
        let file = nr::<S>(of);
        if let Some(which) = self.is_below(file) {
            return self.below().target(at, by, &which, until);
        }
        match self.names.bytes(at, file) {
            Some(Inside::Way(way)) => Ok(Bytes::new(at, &way.way)?),
            Some(Inside::Bytes(_) | Inside::Nothing) | None => Err(FileEnd::OtherKind),
        }
    }
    /// A new file has nothing yet.
    fn wanted_soon(&self, at: &mut At<'_, Top>, of: &Which, from: u64, len: usize) {
        let file = nr::<S>(of);
        if let Some(which) = self.is_below(file)
            && self.names.bytes(at, file).is_none()
            && !wrong!(ALayerTellsTheHostNothing)
        {
            self.below().wanted_soon(at, &which, from, len)
        }
    }
    /// It looks once where the bytes are, and goes on with those.
    fn read(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        of: &Which,
        from: u64,
        to: &mut dyn Takes<S>,
        until: Until,
    ) -> Result<usize, ReadEnd> {
        let file = nr::<S>(of);
        if let Some(bytes) = self.names.bytes(at, file) {
            let bytes = object_of(bytes)?;
            return reads(&bytes, at, me, (from, to));
        }
        let which = self.is_below(file).ok_or(FileEnd::OtherKind)?;
        self.below().read(at, me, &which, from, to, until)
    }
    /// The file's own, if it has some. Otherwise the pages are those of the tree below, and all containers over one image share them.
    fn object(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        writes: MayWrite,
        until: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd> {
        let file = nr::<S>(of);
        if let Some(bytes) = self.names.bytes(at, file)
            && !wrong!(AMappingTakesTheImagesPages)
        {
            return Ok(object_of(bytes)?);
        }
        let which = self.is_below(file).ok_or(FileEnd::OtherKind)?;
        let object = self.below().object(at, by, &which, MayWrite::No, until)?;
        check(
            writes == MayWrite::No || wrong!(AMappingTakesTheImagesPages),
            "somebody maps a file to write, and nobody has opened it for writing",
        );
        Ok(object)
    }
    fn change(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        let asked = self.asks_entry(at, by, of, until)?;
        self.changes(at, by, (of, asked.as_ref()), until, look)
    }
    /// One of the image gets a record for it, and no bytes of its own.
    fn link(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        what: Link<'_>,
        until: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let (_, keeper) = must(
            keeper::<S>(what.file),
            "whoever gives a file a name has it open",
        );
        let place = (nr::<S>(what.folder), what.name);
        let asked = self.asks_to_change(at, by, place, until)?;
        let its = (keeper.file(), &asked);
        self.links(at, by, its, what.stamps, until, look)
    }
    /// No byte is copied, and nothing below a folder is touched. A folder of the image moves too, which Docker can't on some machines.
    fn rename(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        what: Move<'_>,
        until: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let old = self.asks_what_moves(at, by, what.from, until);
        let old = match old {
            Ok(ref old) => old.as_ref(),
            Err(why) => return Err(why),
        };
        let place = (nr::<S>(what.folder), what.name);
        let new = self.asks_to_change(at, by, place, until);
        let new = match new {
            Ok(ref new) => new,
            Err(why) => return Err(why),
        };
        self.renames(at, by, what, (old, new), until, look)
    }
    fn for_writing(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        times: &SaysTimes<'_>,
        until: Until,
    ) -> Result<(), ChangeEnd> {
        if wrong!(AnOpenForWritingDoesntCopy) {
            return Ok(());
        }
        let sets = (Sets::IfNothingHasChanged, times);
        self.gets_its_own(at, by, (of, None), sets, until).map(drop)
    }
    fn write(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        to: WriteTo<'_>,
        from: &mut dyn Source<S>,
        until: Until,
    ) -> Result<Written, WriteEnd> {
        let file = nr::<S>(of);
        let bytes = self.names.bytes(at, file);
        let bytes = must(
            bytes,
            "somebody writes to a file that nobody has opened for writing",
        );
        let bytes = object_of(bytes).map_err(ChangeEnd::from)?;
        let stamps = |at: &mut At<'_, StreamL>, times| self.names.stamps(at, file, times);
        writes(&bytes, at, by.me, (to, from), until, &stamps)
    }
    /// The first change of a file may be this. Then only what stays is copied, and the rest happens to the copy.
    fn cut(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        (to, times): (u64, &SaysTimes<'_>),
        until: Until,
        look: &mut LookAtCut<'_>,
    ) -> Result<(), ChangeEnd> {
        let cut = Some((to, &mut *look));
        let sets = (Sets::Always, times);
        match self.gets_its_own(at, by, (of, cut), sets, until)? {
            Came::Now => Ok(()),
            Came::Before(bytes) => {
                let bytes = object_of(bytes)?;
                let file = nr::<S>(of);
                let stamps = |at: &mut At<'_, SizeL>, times| self.names.stamps(at, file, times);
                cuts(&bytes, at, by.me, (to, times), until, look, &stamps)
            }
        }
    }
    fn ask(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (what, keeps): (What<'_>, Keeps),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        let (folder, name) = match what {
            What::Name(folder, name) => (nr::<S>(folder), name),
            What::Opened(of @ Which::Key(_)) => {
                return self.asks_by_number(at, by, nr::<S>(of), until, look);
            }
            What::Opened(of) => {
                self.asks_open(at, by, (of, keeps), until, look)?;
                if wrong!(AnOpenFileComesBackAsANumber) {
                    return Ok(key(nr::<S>(of)));
                }
                return Ok(of.clone());
            }
        };
        self.asks_by_name(at, by, ((folder, name), keeps), until, look)
    }
    fn make(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: &Which,
        new: New<'_>,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Made<Which>, ChangeEnd> {
        let kind = match new.kind {
            NewKind::File => Kind::File,
            NewKind::Folder => Kind::Folder,
            NewKind::Link(_) => Kind::Link,
            NewKind::Special => Kind::Special,
        };
        let asked = self.asks_to_change(at, by, (nr::<S>(folder), new.name), until)?;
        let mut begins = Begins {
            kind,
            runnable: new.runnable,
            owner: new.owner,
            stamps: new.stamps,
        };
        let bytes = self.inside(at, new.kind)?;
        self.makes(at, &asked, ((&mut begins, bytes), by.whose), look)
    }
    fn remove(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        what: What<'_>,
        stamps: Stamps,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        match what {
            What::Name(folder, name) => {
                let asked = self.asks_to_change(at, by, (nr::<S>(folder), name), until)?;
                self.removes(at, (what, Some(&asked)), (stamps, by.whose), look)
            }
            What::Opened(of) => self.removes_open(at, by, of, (stamps, until), look),
        }
    }
    fn remove_now(
        &self,
        at: &mut At<'_, Drain>,
        whose: Whose,
        of: &Which,
        stamps: Stamps,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let its = keeper::<S>(of).ok_or(ChangeEnd::Missing)?;
        self.names.removes_now(at, its, (stamps, whose), look)
    }
}
