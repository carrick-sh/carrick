//! The packed images that the host has mapped.
#![expect(
    clippy::disallowed_types,
    reason = "whoever publishes a page as code releases, and whoever finds its bit acquires"
)]
use crate::{NoMemory, Sys};
use carrick_arch::{Arch, Frame, PAGE, Pages};
use carrick_sync::{At, HeapL, Law, Level, Locked, MaySleep};
use carrick_wire::{
    Gpa,
    image::{BLOCK, FileBytes, Piece},
    index, wrong,
};
use core::{
    ops::Range,
    slice,
    sync::atomic::{
        AtomicU64,
        Ordering::{Acquire, Release},
    },
};

/// A page of a file or of an object, counted from 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PageNr(pub u64);
impl PageNr {
    /// So many pages further on. No object is as long as the highest number, so that's behind the end of each.
    pub(crate) fn behind(self, Pages(n): Pages) -> PageNr {
        PageNr(self.0.saturating_add(n as u64))
    }
}

/// What this kernel knows of the images that a launch has named. It stays for as long as they do, and that's as long as the machine.
pub(crate) struct Images<S: Sys> {
    /// Where they may be.
    room: Range<Gpa>,
    newest: Locked<Newest, HeapL, S>,
}
struct Newest(Option<&'static Known>);
impl Law for Newest {
    /// Nobody waits for an image.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct Known {
    first: Frame,
    /// Bare: the packed file's bytes.
    all: &'static [u8],
    /// A bit for each page, once it has been published as code.
    published: &'static [AtomicU64],
    before: Option<&'static Known>,
}
impl<S: Sys> Images<S> {
    pub(crate) fn in_room(room: Range<Gpa>) -> Images<S> {
        Images {
            room,
            newest: Locked::new(Newest(None)),
        }
    }
    /// The image that begins with `first`. What is kept of it is made for its first launch, and all others find that.
    fn known<H: MaySleep>(
        &'static self,
        at: &mut At<'_, H>,
        first: Frame,
        all: &'static [u8],
    ) -> Result<&'static Known, NoMemory> {
        let is_it = |it: &Known| {
            let is_same = it.first == first && it.all.len() == all.len();
            is_same && !wrong!(EachLaunchForgetsWhatIsPublished)
        };
        let mut next = self.newest.with(at, |newest, _| newest.0);
        // One control thread launches, one after the other. If there were two, the second would only make bits of its own, and publish
        // each page once more.
        let before = next;
        while let Some(it) = next {
            if is_it(it) {
                return Ok(it);
            }
            next = it.before
        }
        let memory = S::memory();
        let published = memory.keep_zeroed(at, all.len().div_ceil(PAGE).div_ceil(BITS))?;
        let new = Known {
            first,
            all,
            published,
            before,
        };
        let new = memory.keep(at, new)?;
        self.newest.with(at, |newest, _| newest.0 = Some(new));
        Ok(new)
    }
}
/// Pages whose bits are in one word.
const BITS: usize = u64::BITS as usize;

/// A page of an image. **Nobody in the machine can write to it.** So what has been published as code once, stays that for every
/// program. A page that somebody can write to is only a [`Frame`], and there nobody can leave out that step.
#[derive(Clone, Copy)]
pub struct ImagePage {
    frame: Frame,
    /// A page of the kernel's own file has none, and so no bit. It's published for each program: that is one page for each.
    image: Option<&'static Known>,
}
impl ImagePage {
    pub(crate) fn of_the_kernel(frame: Frame) -> ImagePage {
        ImagePage { frame, image: None }
    }
    pub fn frame(self) -> Frame {
        self.frame
    }
    /// Before any entry says that it may be run.
    ///
    /// The bit comes behind the step. So whoever finds it knows that every CPU has heard of this code, and whoever comes at the same
    /// moment and doesn't find it does the step once more.
    pub(crate) fn publish<S: Sys>(self) {
        let Some((word, own)) = self.its_bit() else {
            return S::A::publish_code(self.frame);
        };
        let is_done = word.load(Acquire) & own != 0;
        if !is_done || wrong!(EachProgramPublishesAgain) {
            if wrong!(ItCountsAsPublishedTooEarly) {
                word.fetch_or(own, Release);
            }
            S::A::publish_code(self.frame);
            word.fetch_or(own, Release);
        }
    }
    /// Bare: a word of bits, and a mask with only this page's.
    fn its_bit(self) -> Option<(&'static AtomicU64, u64)> {
        let image = self.image?;
        let nr = self.frame.0.checked_sub(image.first.0)?;
        let word = image.published.get(index(nr) / BITS)?;
        Some((word, 1 << (nr % BITS as u64)))
    }
}

/// The bytes of one image, which a launch names. All programs of that image use the same ones, so nobody in the machine can
/// write there, and this kernel can't either. They stay for as long as the machine.
///
/// The file may be damaged. So whoever reads a number in it checks that before it's used:
/// [`Tables`](carrick_wire::image::Tables) does.
#[derive(Clone, Copy)]
pub struct ImageBytes(&'static Known);
impl ImageBytes {
    /// `None` unless it is whole blocks of 2 MiB in the area that the boot record keeps for images.
    ///
    /// Bare: a count of bytes, as the host has sent it.
    ///
    /// # Safety
    /// If all of it is in that area, the host has mapped an image there. A [`Command`](carrick_wire::Command) that names an
    /// image says so, and nobody else knows.
    pub unsafe fn new<S: Sys, H: MaySleep>(
        holds: &mut At<'_, H>,
        at: Gpa,
        len: u64,
    ) -> Result<Option<ImageBytes>, NoMemory> {
        let images = &S::memory().images;
        let Range { start, end } = &images.room;
        let inside = *start <= at && at.0.checked_add(len).is_some_and(|its| its <= end.0);
        let whole = at.0.is_multiple_of(BLOCK) && len.is_multiple_of(BLOCK) && len > 0;
        if !(inside && whole || wrong!(AnImageLiesAnywhere)) {
            return Ok(None);
        }
        let first = Frame(at.0 / PAGE as u64);
        let all = S::A::window(first).as_ptr();
        #[expect(
            clippy::disallowed_methods,
            reason = "an image is bytes, and nothing else says how many"
        )]
        // SAFETY: the caller says that the host has mapped a file there, and neighbours are neighbours in the window too. Nobody writes to it:
        // the machine can't, and on the host nobody may (`ImageFile` in `carrick-machine`). It stays for as long as the
        // machine.
        let all = unsafe { slice::from_raw_parts(all, index(len)) };
        Ok(Some(ImageBytes(images.known(holds, first, all)?)))
    }
    /// The same one, and not only one with the same bytes.
    pub(crate) fn is(&self, other: &ImageBytes) -> bool {
        self.0.first == other.0.first
    }
    /// Another one for each image of this machine: the number of its first block of 2 MiB in the area for images, from 1 on.
    /// So it's at most 8,192, and says nothing about where the area is.
    ///
    /// Bare: it only tells images apart.
    pub fn number<S: Sys>(&self) -> u64 {
        let first = S::memory().images.room.start.0 / BLOCK;
        let own = self.0.first.0 / (BLOCK / PAGE as u64);
        if wrong!(AllImagesAreOne) {
            return 1;
        }
        own.saturating_sub(first).saturating_add(1)
    }
    /// For [`PackedHead::tables`](carrick_wire::image::PackedHead::tables).
    ///
    /// Bare: a count of bytes, as the packed file has it.
    pub fn file_len(&self) -> u64 {
        self.0.all.len() as u64
    }
    /// `None` if any of it is behind the end of this image, because a [`Piece`] doesn't say which image it's from.
    ///
    /// Only `carrick-files` calls it. Everybody else asks that crate for a file.
    ///
    /// Bare: bytes, as the packed file has them.
    pub fn piece(&self, what: Piece) -> Option<&'static [u8]> {
        let end = what.at().checked_add(what.len())?;
        if wrong!(APieceEndsAnywhere) {
            return self.0.all.get(index(what.at())..);
        }
        self.0.all.get(index(what.at())..index(end))
    }
    /// A page of a file in the image, for a mapping. `None` behind the file's last page, and if the file isn't in this
    /// image. It takes no other [`Piece`], or a program could get the tables.
    pub fn page(&self, file: FileBytes, page: PageNr) -> Option<ImagePage> {
        let file = file.piece();
        let pages = file.len().div_ceil(PAGE as u64);
        if page >= PageNr(pages) && !wrong!(AFileGoesOnForEver) {
            return None;
        }
        let at = (page.0.checked_mul(PAGE as u64)?).checked_add(file.at())?;
        let inside = at.checked_add(PAGE as u64)? <= self.file_len();
        if !inside {
            return None;
        }
        Some(ImagePage {
            frame: Frame(self.0.first.0 + at / PAGE as u64),
            image: Some(self.0),
        })
    }
    /// Behind the file's end, its last page has zeros. In a damaged image there may be something else, such as another file, and
    /// no program may see that. Then this says how many bytes of the page are the file's.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn has_more_behind(&self, file: FileBytes, page: PageNr) -> Option<usize> {
        let file = file.piece();
        let its = file.len().checked_sub(page.0.checked_mul(PAGE as u64)?)?;
        let rest = (PAGE as u64).checked_sub(its)?;
        let end = file.at().checked_add(file.len())?;
        let rest = self.0.all.get(index(end)..index(end.checked_add(rest)?))?;
        let (words, bytes) = rest.as_chunks::<8>();
        let zeros = words.iter().all(|word| *word == [0; 8]) && bytes.iter().all(|byte| *byte == 0);
        (!zeros && !wrong!(ARestIsntLookedAt)).then_some(index(its))
    }
}
