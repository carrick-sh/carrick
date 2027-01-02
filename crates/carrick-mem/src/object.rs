//! What a space can map beside pages of its own: a file's, or memory that several programs share.
use crate::{
    Counted, Held, ImageBytes, Map, NoMemory, PageNr, PageRef, Pooled, Ref, Singles, Sys,
    TakeError, Tally, Vacant,
    file::Data,
    frames::{Need, Nr},
    list::List,
    space::{BlockNr, Shows},
};
use carrick_arch::{Frame, PAGE, Pages, Rights};
use carrick_sync::{At, Drain, Law, Level, Locked, MayAllocate, PagesL};
use carrick_wire::{Atomics, Record, check, image::FileBytes, must, stop, wrong};
use core::{
    marker::PhantomData,
    ptr::{self, NonNull},
};

/// Pages that spaces can map: a file's, or shared memory.
///
/// **Nobody owns a page of an image.** It's there for as long as the machine, nobody in the machine can write to it, and
/// nobody counts it. So an object over an image only says which pages are meant, and two objects of one file are as good as
/// one.
///
/// **Shared memory has pages of its own.** Each comes with the first touch, whoever does that, and all who map the object find
/// that one. It stays for as long as the object, and that's until the last mapping of it has gone.
///
/// **A page of the kernel's own file** is as one of an image: see [`KernelPage`].
pub struct MemObject<S: Sys> {
    pub(crate) back: Back<S>,
}
/// Where its pages come from.
pub(crate) enum Back<S: Sys> {
    Image {
        image: ImageBytes,
        file: FileBytes,
    },
    Zeros {
        nr: Nr,
        len: Pages,
        touched: Locked<Touched<S>, PagesL, S>,
    },
    /// A file in memory, which programs write and cut.
    File(Data<S>),
    /// One page, and nothing behind it: there is more of the kernel.
    Kernels(Frame),
}
/// A page of the kernel's own file that programs may read and run. It's there for as long as the machine, nobody in the machine can write to
/// it, and nobody counts it.
///
/// `REST` is what `T` leaves of the page, and that is zeros. So a program finds nothing there that nobody has meant for it.
#[repr(C, align(4096))]
pub struct KernelPage<T: Record, const REST: usize> {
    begins_with: T,
    /// Bare: nothing, to the end of the page.
    zeros: [u8; REST],
}
impl<T: Record, const REST: usize> KernelPage<T, REST> {
    pub const fn new(begins_with: T) -> KernelPage<T, REST> {
        const {
            check(
                size_of::<T>() + REST == PAGE,
                "the zeros go to the end of the page",
            )
        }
        KernelPage {
            begins_with,
            zeros: [0; REST],
        }
    }
}
/// A page that the kernel goes on writing, and that programs may map. It's an object of shared memory like any other, so it goes with the last
/// mapping and the last of these. Each value in it is an atomic, because programs look at any moment. Behind `T` there are zeros.
pub struct LivePage<S: Sys, T> {
    object: Ref<MemObject<S>>,
    page: Counted<S>,
    begins_with: PhantomData<fn() -> T>,
}
impl<S: Sys, T: Atomics> LivePage<S, T> {
    /// All of it is zeros at first.
    pub fn new<H: carrick_sync::MayAllocate>(at: &mut At<'_, H>) -> Result<Self, TakeError> {
        const {
            check(
                size_of::<T>() <= PAGE && align_of::<T>() <= PAGE,
                "it fits into a page",
            )
        }
        // The kernel writes it, and no program can. So it counts for no container, as the kernel's other records don't.
        let object = MemObject::zeros(at, Pages(1), None)?;
        let mut pages = Singles::of(S::memory().frames.take(at)?);
        let mut block = Some(NewBlock::take(at, Need::CanDoWithout)?);
        let Below::Everybodys(its) = object.page(PageNr(0)) else {
            stop("shared memory has no page of its own")
        };
        let brings = Brings {
            pages: &mut pages,
            block: &mut block,
        };
        let Ok(PageRef::Everybodys(page)) = its.get(at, brings) else {
            stop("a page was there, and shared memory didn't take it")
        };
        if wrong!(ALivePageStays) {
            must(
                S::memory().frames.share(page.frame()).ok(),
                "there is room for one more",
            );
        }
        Ok(LivePage {
            object,
            page,
            begins_with: PhantomData,
        })
    }
    pub fn values(&self) -> &T {
        must(self.page.bytes().view(0), "it fits into a page")
    }
    /// For a mapping. Whoever makes that says that no program writes there.
    pub fn object(&self) -> &Ref<MemObject<S>> {
        &self.object
    }
}
/// The pages of an object that somebody has touched. Nobody else ever has these lists: a space notes each page in its own.
pub(crate) struct Touched<S: Sys> {
    all: Map<BlockNr, List<S>, S>,
    /// Those pages and lists, for the container whose program has made the object. For none are a [`LivePage`] and those of tests.
    held: Option<Held<S>>,
}
impl<S: Sys> Law for Touched<S> {
    /// Nobody waits for a page: whoever finds none brings it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for MemObject<S> {
    /// An image's pages stay where they are. Its own go with its fields. If a CPU may still know of one, the space that had it
    /// has counted it too, and lets go only after a flush.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> MemObject<S> {
    /// A file of an image.
    pub fn of_file<H: carrick_sync::MayAllocate>(
        at: &mut At<'_, H>,
        image: ImageBytes,
        file: FileBytes,
    ) -> Result<Ref<MemObject<S>>, TakeError> {
        MemObject::new(at, Back::Image { image, file })
    }
    /// Memory that begins as zeros, for all who will map it.
    ///
    /// Each of its pages counts once `for_whom`, from its first touch until the object goes. It goes with its last mapping, whatever that has
    /// of it. So a page that nobody has mapped any more still counts, and it still takes a frame.
    ///
    /// It counts there also if somebody in another container has it mapped, and also once the last program `for_whom` it was made has gone.
    /// A file of an image isn't such memory: its pages are the image's, and count for nobody.
    pub fn zeros<H: carrick_sync::MayAllocate>(
        at: &mut At<'_, H>,
        len: Pages,
        for_whom: Option<&Ref<Tally<S>>>,
    ) -> Result<Ref<MemObject<S>>, TakeError> {
        let held = for_whom.map(|tally| Held::nothing(tally.clone()));
        let all = Map::new();
        let (nr, touched) = (Nr::new::<S>(), Locked::new(Touched { all, held }));
        let object = MemObject::new(at, Back::Zeros { nr, len, touched })?;
        S::zero_object_at(ptr::from_ref(&*object).addr());
        Ok(object)
    }
    /// A page of the kernel's own file.
    ///
    /// Bare: `REST` is a part of the page's type.
    pub fn of_the_kernel<H: carrick_sync::MayAllocate, T: Record, const REST: usize>(
        at: &mut At<'_, H>,
        page: &'static KernelPage<T, REST>,
    ) -> Result<Ref<MemObject<S>>, TakeError> {
        let page = NonNull::from(page).cast();
        let frame = S::memory().frames.frame_of_the_kernel(page);
        MemObject::new(at, Back::Kernels(frame))
    }
    pub(crate) fn new<H: carrick_sync::MayAllocate>(
        at: &mut At<'_, H>,
        back: Back<S>,
    ) -> Result<Ref<MemObject<S>>, TakeError> {
        Ref::new(at, &S::memory().objects, MemObject { back })
    }
    fn name(&self) -> ObjectName {
        ObjectName(match &self.back {
            Back::Image { image, file } => Name::File {
                image: if wrong!(TwoImagesAreOne) {
                    Frame(0)
                } else {
                    image.first()
                },
                file: *file,
            },
            Back::Zeros { .. } if wrong!(AllNewMemoryIsOne) => Name::Zeros(Nr(0)),
            Back::Zeros { .. } if wrong!(AnObjectsAddressIsItsName) => {
                Name::Zeros(Nr(ptr::from_ref(self).addr() as u64))
            }
            Back::Zeros { nr, .. } => Name::Zeros(*nr),
            Back::File(data) => Name::InMemory(data.nr),
            Back::Kernels(its) => Name::Kernels(*its),
        })
    }
    /// Of these rights, those that all who share it may have. Nobody writes to an image, and a copy of its page wouldn't be
    /// shared.
    fn for_all(&self, most: Rights) -> Rights {
        let writes = match &self.back {
            Back::Image { .. } | Back::Kernels(_) => wrong!(AnImageIsSharedToWrite),
            Back::Zeros { .. } | Back::File(_) => true,
        };
        Rights {
            write: most.write && writes,
            ..most
        }
    }
    fn page(&self, nr: PageNr) -> Below<'_, S> {
        let (image, file) = match &self.back {
            Back::Image { image, file } => (image, file),
            Back::Zeros { len, .. } if nr >= PageNr(0).behind(*len) => return Below::Nothing,
            Back::Zeros { touched, .. } => return Below::Everybodys(Everybodys { touched, nr }),
            Back::File(data) => return Below::Files(data, nr),
            Back::Kernels(its) if nr == PageNr(0) => return Below::Image(*its),
            Back::Kernels(its) if wrong!(MoreOfTheKernelIsBehind) => {
                return Below::Image(Frame(its.0.saturating_add(nr.0)));
            }
            Back::Kernels(_) => return Below::Nothing,
        };
        let Some(from) = image.frame(*file, nr) else {
            return Below::Nothing;
        };
        match image.has_more_behind(*file, nr) {
            None => Below::Image(from),
            Some(len) => Below::Damaged(Copied {
                from,
                len,
                writes: Writes::Nobody,
            }),
        }
    }
}

impl<S: Sys> MemObject<S> {
    /// An image lies in memory as a whole, and the kernel's own page too. Any other page is there once somebody has touched it.
    fn is_there<H: Level>(&self, at: &mut At<'_, H>, nr: PageNr) -> bool {
        match &self.back {
            Back::Image { .. } | Back::Kernels(_) => true,
            Back::File(data) => data.has_page(at, nr),
            Back::Zeros { touched, .. } => {
                let (block, place) = BlockNr::of_page(nr);
                touched.with(at, |Touched { all, .. }, _| {
                    let slot = all.get(&block).and_then(|list| list.slots().get(place));
                    slot.is_some_and(|slot| slot.frame().is_some())
                })
            }
        }
    }
}

/// What tells an object from all others, as long as the machine lives. Two objects that are as good as one have the same name, such as two
/// of one file.
///
/// It keeps nothing: the object may have ended. An address would do as long as it's there, and then the next object gets that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObjectName(Name);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Name {
    /// The first page of its image, which stays there as long as the machine.
    File {
        image: Frame,
        file: FileBytes,
    },
    Zeros(Nr),
    InMemory(Nr),
    Kernels(Frame),
}
/// One byte of an object. It's the same one for all who can get there, whatever its address is for each of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObjectPlace {
    object: ObjectName,
    page: PageNr,
    /// Bare: so many bytes into the page.
    within: u16,
}
impl ObjectPlace {
    /// The start of a page of the kernel's own file.
    pub const fn kernel_page(frame: Frame) -> ObjectPlace {
        ObjectPlace {
            object: ObjectName(Name::Kernels(frame)),
            page: PageNr(0),
            within: 0,
        }
    }
    /// Whether this byte is in anonymous shared memory (not a file or a page of the kernel).
    pub fn is_shared_memory(&self) -> bool {
        matches!(self.object.0, Name::Zeros(_))
    }
}
/// Who can get to a byte in a program's memory: [`Space::whose`](crate::Space::whose).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// Only whoever has this space.
    Own,
    /// The same, once somebody has written to the page. Until then it's the one that the object has.
    CopyOf(ObjectPlace),
    /// Everybody who has mapped the object.
    Shared(ObjectPlace),
}

/// What a personality keeps for as long as somebody has these pages mapped. On Linux it's the open file that they were mapped from. Nobody
/// here looks into it, but two mappings that keep different ones never become one.
pub trait KeptByAMapping: Send + Sync {}

/// Pages of an object, one after the other.
pub struct Source<S: Sys> {
    pub object: Ref<MemObject<S>>,
    pub first: PageNr,
    /// Nobody ever gets more rights than these there. A shared mapping of a file that is only open for reading has no
    /// `write`, and one of an image never has it, whatever this says. A private one has all, because whoever writes gets a
    /// copy.
    pub most: Rights,
    /// Each part of a mapping has a count of its own, and so has each copy in a child. It goes once no CPU uses the mapping any more.
    pub keeps: Option<Ref<dyn KeptByAMapping>>,
}
impl<S: Sys> Clone for Source<S> {
    fn clone(&self) -> Source<S> {
        self.behind(Pages(0))
    }
}
impl<S: Sys> Source<S> {
    fn behind(&self, pages: Pages) -> Source<S> {
        let skipped = if wrong!(ACutBeginsAnew) {
            Pages(0)
        } else {
            pages
        };
        Source {
            object: self.object.clone(),
            first: self.first.behind(skipped),
            most: self.most,
            keeps: self.keeps.clone().filter(|_| !wrong!(APartKeepsNothing)),
        }
    }
    /// Whether the page behind so many of these is in memory.
    pub(crate) fn is_there<H: Level>(&self, at: &mut At<'_, H>, before: Pages) -> bool {
        self.object.is_there(at, self.first.behind(before))
    }
    /// The page behind so many of these, if it's everybody's and somebody has touched it. It brings none, and counts nobody: the object
    /// keeps each page for as long as it's there itself, and so does whoever has this. A file's page may go with a cut, so it's none of these.
    pub(crate) fn everybodys_if_there<H: Level>(
        &self,
        at: &mut At<'_, H>,
        before: Pages,
    ) -> Option<Frame> {
        let first = if wrong!(ALookBeginsAtTheObjectsFirstPage) {
            PageNr(0)
        } else {
            self.first
        };
        let Below::Everybodys(page) = self.object.page(first.behind(before)) else {
            return None;
        };
        let (block, place) = BlockNr::of_page(page.nr);
        page.touched.with(at, |Touched { all, .. }, _| {
            all.get(&block)?.slots().get(place)?.frame()
        })
    }
    fn place(&self, at: Within) -> ObjectPlace {
        let before = if wrong!(APlaceCountsFromTheMapping) {
            PageNr(0)
        } else {
            self.first
        };
        ObjectPlace {
            object: self.object.name(),
            page: before.behind(at.pages),
            within: if wrong!(APageIsOnePlace) { 0 } else { at.bytes },
        }
    }
    fn keeps_the_same(&self, next: &Source<S>) -> bool {
        match (&self.keeps, &next.keeps) {
            (Some(one), Some(other)) => ptr::addr_eq(&raw const **one, &raw const **other),
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        }
    }
    fn goes_on_in(&self, pages: Pages, next: &Source<S>) -> bool {
        let is_next = self.first.behind(pages) == next.first
            && self.object.name() == next.object.name()
            && (self.most == next.most || wrong!(LimitsArentCompared))
            && (self.keeps_the_same(next) || wrong!(WhatTheyKeepIsntCompared));
        is_next || wrong!(StrangersAreJoined)
    }
}

/// How far a byte is behind the first one of a mapping.
#[derive(Clone, Copy)]
pub(crate) struct Within {
    pub pages: Pages,
    /// Bare: so many bytes into the page behind those.
    pub bytes: u16,
}

/// What is in a mapping.
pub enum Mapped<S: Sys> {
    /// Takes up addresses, and nothing else.
    Reserved,
    /// Private pages over an image, or over zeros. Whoever writes to one gets a page of its own.
    ///
    /// Over shared memory [`map`](crate::Mappings::map) refuses it. A write there would need a copy of a page that others go on
    /// writing to, and no program can ask for that yet: it takes a file in memory (`memfd_create`, `/dev/shm`).
    Private(Option<Source<S>>),
    /// The object's own pages, for all who map them.
    Shared(Source<S>),
}
impl<S: Sys> Clone for Mapped<S> {
    fn clone(&self) -> Mapped<S> {
        self.behind(Pages(0))
    }
}
/// What a new page has at its beginning. Behind it there are zeros.
#[derive(Clone, Copy)]
pub(crate) struct Copied {
    pub from: Frame,
    /// Bare: a count of bytes, at most a page.
    pub len: usize,
    pub writes: Writes,
}
/// Whether somebody may write to a page while another one copies it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Writes {
    Nobody,
    /// It's a file's own. The copy has some of the old bytes then, and some of the new ones, but each word is whole: as if its program had read them
    /// one word after the other.
    Others,
}
impl Copied {
    pub(crate) fn all_of(from: Frame) -> Copied {
        Copied {
            from,
            len: PAGE,
            writes: Writes::Nobody,
        }
    }
    pub(crate) fn of_a_file(from: Frame) -> Copied {
        Copied {
            writes: Writes::Others,
            ..Copied::all_of(from)
        }
    }
}
/// What a program finds in a page of a mapping, as long as its space has none of its own there.
pub(crate) enum Below<'a, S: Sys> {
    Zeros,
    /// The object's own page, there or not yet.
    Everybodys(Everybodys<'a, S>),
    /// A file's own page, if that is so long.
    Files(&'a Data<S>, PageNr),
    /// The image's own page, which nobody may write to.
    Image(Frame),
    /// The same, but only this much of it is the file's.
    Damaged(Copied),
    /// The object has no such page.
    Nothing,
}
/// A page of shared memory.
pub(crate) struct Everybodys<'a, S: Sys> {
    touched: &'a Locked<Touched<S>, PagesL, S>,
    nr: PageNr,
}
/// An object's list for 2 MiB without pages, and its place among the others. Both are taken before the lock.
pub(crate) struct NewBlock<S: Sys>(pub(crate) Vacant<BlockNr, List<S>, S>, pub(crate) List<S>);
impl<S: Sys> NewBlock<S> {
    pub(crate) fn take<H: MayAllocate>(
        at: &mut At<'_, H>,
        need: Need,
    ) -> Result<NewBlock<S>, TakeError> {
        let room = Vacant::new_as(at, need)?;
        let list = S::memory().frames.take_as(at, need)?;
        Ok(NewBlock(room, List::new(list)))
    }
}
/// Memory for one, taken while nothing is held.
pub(crate) struct Brings<'a, S: Sys> {
    pub pages: &'a mut Singles<S>,
    pub block: &'a mut Option<NewBlock<S>>,
}
/// Why nobody gets the page now.
pub(crate) enum NoPage {
    /// This has to be there first.
    Lacks { page: bool, block: bool },
    /// It has as many owners as a page may have.
    NoMemory,
}
impl From<NoMemory> for NoPage {
    fn from(_: NoMemory) -> Self {
        NoPage::NoMemory
    }
}
impl<S: Sys> Everybodys<'_, S> {
    /// The page, for one more. If nobody has touched it yet, it comes from `brings`. If that isn't enough, nothing has changed.
    ///
    /// The look and what follows are one hold of the lock. So of two spaces that bring a page, the second finds the first one's.
    pub(crate) fn get<H: Level>(
        self,
        at: &mut At<'_, H>,
        brings: Brings<'_, S>,
    ) -> Result<PageRef<S>, NoPage> {
        let (block, place) = BlockNr::of_page(self.nr);
        self.touched.with(at, |Touched { all, held }, _| {
            let there = all.get(&block);
            let slot = there.and_then(|list| list.slots().get(place));
            let page = slot.and_then(|slot| slot.for_one_more());
            let brings_another = wrong!(TheSecondBringsItsOwn) && brings.pages.left().0 > 0;
            if let Some(page) = page.filter(|_| !brings_another) {
                return Ok(PageRef::Everybodys(page?));
            }
            let lacks_page = brings.pages.left().0 == 0;
            let lacks_block = there.is_none() && brings.block.is_none();
            if lacks_page || lacks_block {
                return Err(NoPage::Lacks {
                    page: lacks_page,
                    block: lacks_block,
                });
            }
            let brings_a_list = there.is_none();
            if brings_a_list {
                let NewBlock(room, list) = must(brings.block.take(), "it's there");
                let old = all.insert(room, block, list);
                check(old.is_none(), "PAGE: a block takes the place of another")
            }
            let page = must(brings.pages.next(), "it's there");
            let its_list = brings_a_list && !wrong!(AnObjectForgetsItsLists);
            if let Some(held) = held.as_mut().filter(|_| !wrong!(AnObjectHoldsNothing)) {
                held.more(Pages(1 + usize::from(its_list)))
            }
            let slots = all.get_mut(&block).and_then(List::slots_mut);
            let slot = slots.and_then(|slots| slots.get_mut(place));
            Ok(must(slot, "a block has a place for it").begins_with(page)?)
        })
    }
}
impl<S: Sys> Mapped<S> {
    /// What nobody can have yet.
    pub(crate) fn cant_be_yet(&self) -> bool {
        let is_private = matches!(self, Mapped::Private(_));
        self.source()
            .is_some_and(|source| match &source.object.back {
                Back::Zeros { .. } => is_private,
                Back::Image { .. } | Back::File(_) | Back::Kernels(_) => false,
            })
    }
    /// The file in memory that it shows, and its first page there. Those pages stand only in page tables, and only the [copies](Self::has_copies)
    /// of a private mapping stand in a list.
    pub(crate) fn file(&self) -> Option<(&Data<S>, PageNr)> {
        let Source { object, first, .. } = self.source()?;
        match &object.back {
            Back::File(data) => Some((data, *first)),
            Back::Image { .. } | Back::Zeros { .. } | Back::Kernels(_) => None,
        }
    }
    /// It's private, and of a file in memory. Whoever writes there gets a copy of the page, and a cut of the file takes that away too.
    pub(crate) fn has_copies(&self) -> bool {
        matches!(self, Mapped::Private(_)) && self.file().is_some()
    }
    /// What an entry of the file's own page allows here, if the mapping has these rights. In a private one nobody writes to it.
    pub(crate) fn of_the_files(&self, rights: Rights) -> Rights {
        Rights {
            write: rights.write && (!self.has_copies() || wrong!(ACopyIsNeverMade)),
            ..rights
        }
    }
    fn source(&self) -> Option<&Source<S>> {
        match self {
            Mapped::Reserved | Mapped::Private(None) => None,
            Mapped::Private(Some(source)) | Mapped::Shared(source) => Some(source),
        }
    }
    /// Whether this mapping is backed by a [`MemObject`] (file or shared memory).
    #[cfg(carrick_planted)]
    pub(crate) fn has_object(&self) -> bool {
        self.source().is_some()
    }
    /// The same without its first pages.
    pub(crate) fn behind(&self, pages: Pages) -> Mapped<S> {
        match self {
            Mapped::Reserved => Mapped::Reserved,
            Mapped::Private(source) => {
                Mapped::Private(source.as_ref().map(|source| source.behind(pages)))
            }
            Mapped::Shared(source) => Mapped::Shared(source.behind(pages)),
        }
    }
    /// Is `next` what comes behind so many pages of this one?
    pub(crate) fn goes_on_in(&self, pages: Pages, next: &Mapped<S>) -> bool {
        match (self, next) {
            (Mapped::Reserved, Mapped::Reserved)
            | (Mapped::Private(None), Mapped::Private(None)) => true,
            (Mapped::Private(Some(one)), Mapped::Private(Some(next)))
            | (Mapped::Shared(one), Mapped::Shared(next)) => one.goes_on_in(pages, next),
            (Mapped::Reserved | Mapped::Private(_) | Mapped::Shared(_), _) => false,
        }
    }
    pub(crate) fn shows(&self) -> Shows {
        match self {
            Mapped::Reserved => Shows::Nothing,
            Mapped::Private(None) => Shows::Zeros,
            Mapped::Private(Some(_)) => Shows::Copies,
            Mapped::Shared(_) => Shows::Shared,
        }
    }
    /// What anybody may ever do there. `None` if there are no pages.
    pub(crate) fn most(&self) -> Option<Rights> {
        const ALL: Rights = Rights {
            write: true,
            execute: true,
        };
        match self {
            Mapped::Reserved => None,
            Mapped::Private(None) => Some(ALL),
            Mapped::Private(Some(source)) => Some(source.most),
            Mapped::Shared(source) => Some(source.object.for_all(source.most)),
        }
    }
    /// Whose the byte there is. `None` if there is no such page.
    pub(crate) fn whose(&self, at: Within) -> Option<Whose> {
        if matches!(self.below(at.pages), Below::Nothing) && !wrong!(ThereIsNoEnd) {
            return None;
        }
        Some(match self {
            Mapped::Reserved => return None,
            Mapped::Private(None) => Whose::Own,
            Mapped::Private(Some(source)) => Whose::CopyOf(source.place(at)),
            Mapped::Shared(source) if wrong!(ASharedPlaceIsACopy) => {
                Whose::CopyOf(source.place(at))
            }
            Mapped::Shared(source) => Whose::Shared(source.place(at)),
        })
    }
    /// So many of its pages come before that one.
    pub(crate) fn below(&self, before: Pages) -> Below<'_, S> {
        self.source().map_or(Below::Zeros, |source| {
            source.object.page(source.first.behind(before))
        })
    }
}
