//! What a space can map beside pages of its own: a file's, or memory that several programs share.
use crate::{ImageBytes, NoMemory, PageNr, Pooled, Ref, Sys};
use carrick_arch::{Frame, PAGE, Pages, Rights};
use carrick_sync::{At, Drain, MaySleep};
use carrick_wire::{image::FileBytes, wrong};
use core::marker::PhantomData;

/// Pages that spaces can map: a file's, or shared memory.
///
/// **Nobody owns a page of an image.** It's there for as long as the machine, nobody in the machine can write to it, and
/// nobody counts it. So an object over an image only says which pages are meant, and two objects of one file are as good as
/// one.
pub struct MemObject<S: Sys> {
    back: Back,
    of: PhantomData<fn() -> S>,
}
/// Where its pages come from.
enum Back {
    Image { image: ImageBytes, file: FileBytes },
}
impl<S: Sys> Pooled for MemObject<S> {
    /// An image's pages stay where they are.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> MemObject<S> {
    /// A file of an image.
    pub fn of_file<H: MaySleep>(
        at: &mut At<'_, H>,
        image: ImageBytes,
        file: FileBytes,
    ) -> Result<Ref<MemObject<S>>, NoMemory> {
        let back = Back::Image { image, file };
        let of = PhantomData;
        Ref::new(at, &S::memory().objects, MemObject { back, of })
    }
    fn has_the_pages_of(&self, other: &MemObject<S>) -> bool {
        let (
            Back::Image { image, file },
            Back::Image {
                image: its,
                file: of,
            },
        ) = (&self.back, &other.back);
        image.is(its) && file == of
    }
    fn page(&self, nr: PageNr) -> Below {
        let Back::Image { image, file } = &self.back;
        let Some(from) = image.frame(*file, nr) else {
            return Below::Nothing;
        };
        match image.has_more_behind(*file, nr) {
            None => Below::Image(from),
            Some(len) => Below::Damaged(Copied { from, len }),
        }
    }
}

/// Pages of an object, one after the other.
pub struct Source<S: Sys> {
    pub object: Ref<MemObject<S>>,
    pub first: PageNr,
    /// Nobody ever gets more rights than these there. A shared mapping of a file that is only open for reading has no
    /// `write`. A private one has all, because whoever writes gets a copy.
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
    fn goes_on_in(&self, pages: Pages, next: &Source<S>) -> bool {
        let is_next = self.first.behind(pages) == next.first
            && self.object.has_the_pages_of(&next.object)
            && self.most == next.most;
        is_next || wrong!(StrangersAreJoined)
    }
}

/// What is in a mapping.
pub enum Mapped<S: Sys> {
    /// Takes up addresses, and nothing else.
    Reserved,
    /// Private pages over an object, or over zeros. Whoever writes to one gets a page of its own.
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
pub(crate) enum Below {
    Zeros,
    /// The image's own page, which nobody may write to.
    Image(Frame),
    /// The same, but only this much of it is the file's.
    Damaged(Copied),
    /// The object has no such page.
    Nothing,
}
impl<S: Sys> Mapped<S> {
    fn source(&self) -> Option<&Source<S>> {
        match self {
            Mapped::Reserved | Mapped::Private(None) => None,
            Mapped::Private(Some(source)) | Mapped::Shared(source) => Some(source),
        }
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
    /// What anybody may ever do there. `None` if there are no pages.
    pub(crate) fn most(&self) -> Option<Rights> {
        const ALL: Rights = Rights {
            write: true,
            execute: true,
        };
        match self {
            Mapped::Reserved => None,
            Mapped::Private(None) => Some(ALL),
            Mapped::Private(Some(source)) | Mapped::Shared(source) => Some(source.most),
        }
    }
    /// So many of its pages come before that one.
    pub(crate) fn below(&self, before: Pages) -> Below {
        self.source().map_or(Below::Zeros, |source| {
            source.object.page(source.first.behind(before))
        })
    }
}
