//! What a space can map beside pages of its own: a file's, or memory that several programs share.
use crate::{
    ImageBytes, Map, NoMemory, PageNr, PageRef, Pooled, Ref, Singles, Sys, Vacant,
    list::List,
    space::{BlockNr, Shows},
};
use carrick_arch::{Frame, PAGE, Pages, Rights};
use carrick_sync::{At, Drain, Law, Level, Locked, MayAllocate, MayWaitForever, PagesL};
use carrick_wire::{Record, check, image::FileBytes, must, wrong};
use core::ptr::{self, NonNull};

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
    back: Back<S>,
}
/// Where its pages come from.
enum Back<S: Sys> {
    Image {
        image: ImageBytes,
        file: FileBytes,
    },
    Zeros {
        number: ObjectNr,
        len: Pages,
        touched: Locked<Touched<S>, PagesL, S>,
    },
    /// One page, and nothing behind it: there is more of the kernel.
    Kernels(Frame),
}
/// Of memory that programs share. Nobody gets a number a second time as long as the machine lives. An address wouldn't do: somebody may
/// still wait for a place in memory that has gone, and new memory may get that address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ObjectNr(u64);
/// The number that was given out last.
pub(crate) struct LastObject(ObjectNr);
impl LastObject {
    pub(crate) const fn new() -> LastObject {
        LastObject(ObjectNr(0))
    }
    fn next(&mut self) -> ObjectNr {
        if !wrong!(AllObjectsHaveOneNumber) {
            let next = self.0.0.checked_add(1);
            self.0 = ObjectNr(must(next, "nobody makes 2^64 objects"))
        }
        self.0
    }
}
impl Law for LastObject {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Which page of which object it is, for all time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PlaceInIt {
    /// Nobody else ever gets a page of an image, or of the kernel's own file. So two objects over one file have the same places.
    Ever(Frame),
    Of(ObjectNr, PageNr),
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
/// The pages of an object that somebody has touched. Nobody else ever has these lists: a space notes each page in its own.
struct Touched<S: Sys>(Map<BlockNr, List<S>, S>);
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
    pub fn of_file<H: MayWaitForever>(
        at: &mut At<'_, H>,
        image: ImageBytes,
        file: FileBytes,
    ) -> Result<Ref<MemObject<S>>, NoMemory> {
        MemObject::new(at, Back::Image { image, file })
    }
    /// Memory that begins as zeros, for all who will map it.
    pub fn zeros<H: MayWaitForever>(
        at: &mut At<'_, H>,
        len: Pages,
    ) -> Result<Ref<MemObject<S>>, NoMemory> {
        let number = S::memory().last_object.with(at, |last, _| last.next());
        let touched = Locked::new(Touched(Map::new()));
        let back = Back::Zeros {
            number,
            len,
            touched,
        };
        MemObject::new(at, back)
    }
    /// A page of the kernel's own file.
    ///
    /// Bare: `REST` is a part of the page's type.
    pub fn of_the_kernel<H: MayWaitForever, T: Record, const REST: usize>(
        at: &mut At<'_, H>,
        page: &'static KernelPage<T, REST>,
    ) -> Result<Ref<MemObject<S>>, NoMemory> {
        let page = NonNull::from(page).cast();
        let frame = S::memory().frames.frame_of_the_kernel(page);
        MemObject::new(at, Back::Kernels(frame))
    }
    fn new<H: MayWaitForever>(
        at: &mut At<'_, H>,
        back: Back<S>,
    ) -> Result<Ref<MemObject<S>>, NoMemory> {
        Ref::new(at, &S::memory().objects, MemObject { back })
    }
    fn has_the_pages_of(&self, other: &MemObject<S>) -> bool {
        match (&self.back, &other.back) {
            (
                Back::Image { image, file },
                Back::Image {
                    image: its,
                    file: of,
                },
            ) => (image.is(its) || wrong!(TwoImagesAreOne)) && file == of,
            (Back::Zeros { .. }, Back::Zeros { .. }) => {
                ptr::eq(self, other) || wrong!(AllNewMemoryIsOne)
            }
            (Back::Kernels(one), Back::Kernels(other)) => one == other,
            (Back::Image { .. } | Back::Zeros { .. } | Back::Kernels(_), _) => false,
        }
    }
    /// Of these rights, those that all who share it may have. Nobody writes to an image, and a copy of its page wouldn't be
    /// shared.
    fn for_all(&self, most: Rights) -> Rights {
        let writes = match &self.back {
            Back::Image { .. } | Back::Kernels(_) => wrong!(AnImageIsSharedToWrite),
            Back::Zeros { .. } => true,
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
            Back::Zeros {
                number, touched, ..
            } => {
                let object = *number;
                return Below::Everybodys(Everybodys {
                    object,
                    touched,
                    nr,
                });
            }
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
            Some(len) => Below::Damaged(Copied { from, len }),
        }
    }
}

impl<S: Sys> MemObject<S> {
    /// `None` if it ends before that page.
    fn place(&self, nr: PageNr) -> Option<PlaceInIt> {
        match self.page(nr) {
            Below::Image(frame) | Below::Damaged(Copied { from: frame, .. }) => {
                Some(PlaceInIt::Ever(frame))
            }
            Below::Everybodys(its) => Some(PlaceInIt::Of(its.object, nr)),
            Below::Zeros | Below::Nothing => None,
        }
    }
    /// An image lies in memory as a whole, and the kernel's own page too. Any other page is there once somebody has touched it.
    fn is_there<H: Level>(&self, at: &mut At<'_, H>, nr: PageNr) -> bool {
        match &self.back {
            Back::Image { .. } | Back::Kernels(_) => true,
            Back::Zeros { touched, .. } => {
                let (block, place) = BlockNr::of_page(nr);
                touched.with(at, |Touched(all), _| {
                    let slot = all.get(&block).and_then(|list| list.slots().get(place));
                    slot.is_some_and(|slot| slot.frame().is_some())
                })
            }
        }
    }
}

/// Pages of an object, one after the other.
pub struct Source<S: Sys> {
    pub object: Ref<MemObject<S>>,
    pub first: PageNr,
    /// Nobody ever gets more rights than these there. A shared mapping of a file that is only open for reading has no
    /// `write`, and one of an image never has it, whatever this says. A private one has all, because whoever writes gets a
    /// copy.
    pub most: Rights,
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
        }
    }
    /// Whether the page behind so many of these is in memory.
    pub(crate) fn is_there<H: Level>(&self, at: &mut At<'_, H>, before: Pages) -> bool {
        self.object.is_there(at, self.first.behind(before))
    }
    /// So many pages behind the first one: which that is, for all who have it.
    pub(crate) fn place(&self, before: Pages) -> Option<PlaceInIt> {
        self.object.place(self.first.behind(before))
    }
    fn goes_on_in(&self, pages: Pages, next: &Source<S>) -> bool {
        let is_next = self.first.behind(pages) == next.first
            && self.object.has_the_pages_of(&next.object)
            && (self.most == next.most || wrong!(LimitsArentCompared));
        is_next || wrong!(StrangersAreJoined)
    }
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
}
impl Copied {
    pub(crate) fn all_of(from: Frame) -> Copied {
        Copied { from, len: PAGE }
    }
}
/// What a program finds in a page of a mapping, as long as its space has none of its own there.
pub(crate) enum Below<'a, S: Sys> {
    Zeros,
    /// The object's own page, there or not yet.
    Everybodys(Everybodys<'a, S>),
    /// The image's own page, which nobody may write to.
    Image(Frame),
    /// The same, but only this much of it is the file's.
    Damaged(Copied),
    /// The object has no such page.
    Nothing,
}
/// A page of shared memory.
pub(crate) struct Everybodys<'a, S: Sys> {
    object: ObjectNr,
    touched: &'a Locked<Touched<S>, PagesL, S>,
    nr: PageNr,
}
/// An object's list for 2 MiB without pages, and its place among the others. Both are taken before the lock.
pub(crate) struct NewBlock<S: Sys>(Vacant<BlockNr, List<S>, S>, List<S>);
impl<S: Sys> NewBlock<S> {
    pub(crate) fn take<H: MayAllocate>(at: &mut At<'_, H>) -> Result<NewBlock<S>, NoMemory> {
        let room = Vacant::new(at)?;
        Ok(NewBlock(room, List::new(S::memory().frames.take(at)?)))
    }
}
/// Memory for one, taken while nothing is held.
pub(crate) struct Brings<'a, S: Sys> {
    pub pages: &'a mut Singles<S>,
    pub block: &'a mut Option<NewBlock<S>>,
}
/// What has to be there first.
pub(crate) struct Lacks {
    pub page: bool,
    pub block: bool,
}
impl<S: Sys> Everybodys<'_, S> {
    /// The page, for one more. If nobody has touched it yet, it comes from `brings`. If that isn't enough, nothing has changed.
    ///
    /// The look and what follows are one hold of the lock. So of two spaces that bring a page, the second finds the first one's.
    pub(crate) fn get<H: Level>(
        self,
        at: &mut At<'_, H>,
        brings: Brings<'_, S>,
    ) -> Result<PageRef<S>, Lacks> {
        let (block, place) = BlockNr::of_page(self.nr);
        self.touched.with(at, |Touched(all), _| {
            let there = all.get(&block);
            let slot = there.and_then(|list| list.slots().get(place));
            let page = slot.and_then(|slot| slot.for_one_more());
            let brings_another = wrong!(TheSecondBringsItsOwn) && brings.pages.left().0 > 0;
            if let Some(page) = page.filter(|_| !brings_another) {
                return Ok(PageRef::Everybodys(page));
            }
            let lacks = Lacks {
                page: brings.pages.left().0 == 0,
                block: there.is_none() && brings.block.is_none(),
            };
            if lacks.page || lacks.block {
                return Err(lacks);
            }
            if there.is_none() {
                let NewBlock(room, list) = must(brings.block.take(), "it's there");
                let old = all.insert(room, block, list);
                check(old.is_none(), "PAGE: a block takes the place of another")
            }
            let page = must(brings.pages.next(), "it's there");
            let slots = all.get_mut(&block).and_then(List::slots_mut);
            let slot = slots.and_then(|slots| slots.get_mut(place));
            Ok(must(slot, "a block has a place for it").begins_with(page))
        })
    }
}
impl<S: Sys> Mapped<S> {
    /// What nobody can have yet.
    pub(crate) fn is_private_over_shared(&self) -> bool {
        match self {
            Mapped::Private(Some(source)) => matches!(source.object.back, Back::Zeros { .. }),
            Mapped::Private(None) | Mapped::Reserved | Mapped::Shared(_) => false,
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
    /// So many of its pages come before that one.
    pub(crate) fn below(&self, before: Pages) -> Below<'_, S> {
        self.source().map_or(Below::Zeros, |source| {
            source.object.page(source.first.behind(before))
        })
    }
}
