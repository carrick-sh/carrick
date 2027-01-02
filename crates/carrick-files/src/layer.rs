//! A container's root: a layer over a tree that nobody changes (plan of 6.6 on #5819). Each container has its own, and together they have one tree below.
//!
//! **Files and folders can be made and removed.** What a file has in it isn't built yet, so a new one is empty, and every other change is
//! [`ChangeEnd::ReadOnly`]. Who has which name, and who keeps which file, is in `over.rs`.
//!
//! **A look-up gives a number:** the one that the tree below has for a file, or a new one above all of those. It takes no memory and leaves nothing.
//! Whoever keeps a file has it as [`Which::Held`].
//!
//! **Everything that the tree below has to say comes before a hold,** and so does all memory. Only [`Frozen`] is asked in one.
use crate::{
    Asker, Asks, Attr, Can, ChangeEnd, Custody, Each, EntryNr, FileEnd, FileId, FileNr, Found,
    Frozen, Held, Keeps, Key, Kind, Lasts, Listed, ListedEnd, Look, Made, Makes, Mark, MayWrite,
    Name, Named, New, NewKind, Node, ReadEnd, Removes, RowNr, SameNames, Sought, Stamps, Takes,
    TakesNotes, Tree, TreeId, TreeSize, What, Which, Whose,
    memory::{FEW, ItsBytes, LISTS, LongName, One, Wanted},
    names::{Begins, NO_ENTRY, Was},
    over::{self, Above, Aim, Before, Below, Has, Names, Over, Parts, Place, Removals, Wants},
    wrong,
};
use carrick_arch::Pages;
use carrick_kernel::{Secret, parts::Portions};
use carrick_mem::{
    Array, Bytes, MemObject, Pool, Pooled, Purse, Ref, Sys, TakeError, Tally, as_dyn,
};
use carrick_sync::{At, Current, Drain, MayAllocate, PositionL, StreamL, Top, Until};
use carrick_wire::must;
use core::{any::Any, num::NonZeroU64, ops::ControlFlow};

/// The root of the tree below. Only that tree is asked for.
struct Under<S: Sys>(Node<S>);
impl<S: Sys> Under<S> {
    fn frozen(&self) -> &dyn Frozen<S> {
        must(self.0.frozen(), "a layer lies over what never changes")
    }
}
impl<S: Sys> Below for Under<S> {
    fn free_numbers(&self) -> Found {
        self.frozen().free_numbers()
    }
    fn count(&self, folder: FileNr) -> Result<u64, FileEnd> {
        self.frozen().count(folder)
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
        let purse = Ref::new(at, &self.purses, Purse::new(new.by))?;
        let (names, root) = self.names(at, new.id, below, purse.clone())?;
        let layer = Layer {
            id: new.id,
            names,
            called: &self.called,
            purse,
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
    purse: Ref<Purse<S>>,
    secret: Secret,
}
impl<S: Sys> Pooled for Layer<S> {
    /// However much has been changed in it, that goes in parts.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        Portions::ends(self.names.clone(), at)
    }
}
/// What somebody has who has only looked a file up. It's the same for one from below and for a new one.
fn key(file: FileNr) -> Which {
    let nr = must(NonZeroU64::new(file.0), "a file has a number");
    Which::Key(Key::new(RowNr::new(0), Some(Named::new(0, nr)), None))
}
/// What somebody has who keeps a file. `None` for what has only been looked up.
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
    #[inline(never)]
    fn above_a_folder(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: FileNr,
        until: Until,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd> {
        if let Some((above, name)) = self.names.called(at, folder)? {
            return Ok(Some((key(above), Bytes::new(at, name.name().bytes())?)));
        }
        let which = must(self.is_below(folder), "the layer knows where its own are");
        let above = self.below().above(at, by, &which, until)?;
        Ok(above.map(|(which, name)| (key(FileNr(self.below().id(&which).nr)), name)))
    }
    /// Where the entry is by which a file was opened. Whoever has only looked it up has none.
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
        whose: Whose,
        (asked, keeps): (&Asked<'_>, Keeps),
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        let needs = self.removal(at, asked, keeps)?;
        let wants = Wants::Name(asked.place());
        let (entry, keeper) = Over::ask(&self.names, at, &wants, whose, look)?;
        keeper.removes_later(at, entry, needs);
        Ok(which(entry, keeper))
    }
    #[inline(never)]
    fn makes(
        &self,
        at: &mut At<'_, PositionL>,
        asked: &Asked<'_>,
        (begins, whose): (&mut Begins, Whose),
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
        let place = asked.map(Asked::place::<S>);
        let aim = match (what, place) {
            (What::Name(..), Some(place)) => Aim::Name(place),
            (What::Name(..), None) => return Err(ChangeEnd::Missing),
            (What::Opened(of), place) => {
                let entry = keeper::<S>(of).map_or(NO_ENTRY, |(entry, _)| entry);
                Aim::Entry(entry, place)
            }
        };
        let rooms = needs.first_mut().map(|it| &mut it.rooms);
        (self.names).remove(at, &aim, rooms, stamps, look)
    }
    /// Somebody has looked it up, and keeps it from now on.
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
        let asked = self.asks_entry(at, by, of, until)?;
        let needs = match &asked {
            Some(asked) => self.removal(at, asked, keeps)?,
            None => Array::new(),
        };
        let place = asked.as_ref().map(Asked::place::<S>);
        self.looks_at_open(at, by, (entry, keeper, place), until, look)?;
        keeper.removes_later(at, entry, needs);
        Ok(())
    }
    #[inline(never)]
    fn looks_at_open(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (entry, keeper, place): (EntryNr, &Keeper<S>, Option<Place<'_, LongName<S>>>),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let file = keeper.file();
        let below = self.attr_below(at, by, file, until)?;
        let aim = Aim::Entry(entry, place);
        (self.names).ask_open(at, (file, below.as_ref()), &aim, by.whose, look)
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
            match self.names.lists_below(at, place, FileNr(one.nr)) {
                Ok(Some(file)) => return each(at, Listed { nr: file.0, ..one }),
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
    /// Nothing of its own has bytes yet: see [`Tree::read`] here.
    fn pages(&self, _: &mut At<'_, PositionL>, _: &Which) -> Option<Pages> {
        None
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
        let found = (self.names).find(at, folder, self.wanted(name), below)?;
        #[cfg(carrick_planted)]
        if let Some(found) = found
            && wrong!(ALookUpLeavesARecord)
        {
            self.names.leaves_a_record(at, found)?
        }
        Ok(found.map(key))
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
        Ok(match self.names.above(at, (folder, has(of)), below)? {
            Above::Is(folder) => key(folder),
            Above::Was(keeper) => which(NO_ENTRY, keeper),
        })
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
    /// Only the tree below has links.
    fn target(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Bytes<S>, FileEnd> {
        let which = self.is_below(nr::<S>(of)).ok_or(FileEnd::OtherKind)?;
        self.below().target(at, by, &which, until)
    }
    /// A new file has nothing yet.
    fn wanted_soon(&self, at: &mut At<'_, Top>, of: &Which, from: u64, len: usize) {
        if let Some(which) = self.is_below(nr::<S>(of))
            && !wrong!(ALayerTellsTheHostNothing)
        {
            self.below().wanted_soon(at, &which, from, len)
        }
    }
    /// Nothing is in a new file yet.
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
        if let Some(which) = self.is_below(file) {
            return self.below().read(at, me, &which, from, to, until);
        }
        let attr = (self.names).attr(at, (file, has(of)), None, Whose::First)?;
        match attr.kind {
            Kind::File => Ok(0),
            Kind::Folder | Kind::Link | Kind::Special => Err(FileEnd::OtherKind.into()),
        }
    }
    fn finds(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        from: u64,
        sought: Sought,
        until: Until,
    ) -> Result<Option<u64>, FileEnd> {
        let file = nr::<S>(of);
        if let Some(which) = self.is_below(file) {
            return self.below().finds(at, by, &which, from, sought, until);
        }
        let attr = (self.names).attr(at, (file, has(of)), None, Whose::First)?;
        match attr.kind {
            Kind::File => Ok(None),
            Kind::Folder | Kind::Link | Kind::Special => Err(FileEnd::OtherKind),
        }
    }
    /// The pages are those of the tree below. So all containers over one image share them.
    fn object(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        writes: MayWrite,
        until: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd> {
        let Some(which) = self.is_below(nr::<S>(of)) else {
            let kind = self.attr(at, by, of, until)?.kind;
            return Err(match (kind, writes) {
                (Kind::File, MayWrite::Yes) => ChangeEnd::ReadOnly,
                (Kind::File | Kind::Folder | Kind::Link | Kind::Special, _) => {
                    FileEnd::OtherKind.into()
                }
            });
        };
        self.below().object(at, by, &which, writes, until)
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
        let asked = self.asks_to_change(at, by, (folder, name), until)?;
        self.asks_by_name(at, by.whose, (&asked, keeps), look)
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
            NewKind::Link(_) | NewKind::Special => return Err(ChangeEnd::NotThisKind),
        };
        let asked = self.asks_to_change(at, by, (nr::<S>(folder), new.name), until)?;
        let mut begins = Begins {
            kind,
            runnable: new.runnable,
            owner: new.owner,
            stamps: new.stamps,
        };
        self.makes(at, &asked, (&mut begins, by.whose), look)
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
