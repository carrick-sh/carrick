//! The packed images that the host has mapped.
#![expect(
    clippy::disallowed_types,
    reason = "whoever publishes a page as code releases, and whoever finds its bit acquires"
)]
use crate::Sys;
use carrick_arch::{Arch, Frame, PAGE, Pages};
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

/// Where the host may map images, and which of their pages have been published as code.
pub(crate) struct Images {
    room: Range<Gpa>,
    /// A bit for each page at the beginning of `room`.
    published: &'static [AtomicU64],
}
impl Images {
    /// So much of the room has a bit for each page: several large images, and it takes 64 KiB. A page behind that is published again
    /// for each program that runs it.
    const WITH_BITS: u64 = 2 << 30;
    const IN_A_WORD: u64 = u64::BITS as u64;

    /// How much [`new`](Images::new) wants.
    pub(crate) fn table(room: &Range<Gpa>) -> Pages {
        let with_bits = (room.end.0.saturating_sub(room.start.0)).min(Self::WITH_BITS);
        Pages(index(with_bits).div_ceil(PAGE).div_ceil(8 * PAGE))
    }
    /// # Safety
    /// The [`table`](Images::table) pages from `table` on are frames of RAM that nobody else uses, ever, and they are zero.
    #[expect(
        clippy::disallowed_methods,
        reason = "a table of our own, not bytes that mean something"
    )]
    pub(crate) unsafe fn new<S: Sys>(room: Range<Gpa>, table: Gpa) -> Images {
        let Pages(pages) = Images::table(&room);
        let words = pages * PAGE / size_of::<AtomicU64>();
        let first = S::A::window(Frame(table.0 / PAGE as u64)).cast::<AtomicU64>();
        // SAFETY: the caller's. Zero is a word.
        let published = unsafe { slice::from_raw_parts(first.as_ptr(), words) };
        Images { room, published }
    }
    /// The word with this page's bit, and a mask with only that one. `None` in front of the images and behind [`WITH_BITS`](Images::WITH_BITS).
    ///
    /// Bare: a word of bits.
    fn bit_of(&self, page: ImagePage) -> Option<(&'static AtomicU64, u64)> {
        let first = self.room.start.0 / PAGE as u64;
        let nr = page.0.0.checked_sub(first)?;
        let mut word = index(nr / Self::IN_A_WORD);
        if wrong!(TheBitsBeginAgain) {
            word %= self.published.len()
        }
        let word = self.published.get(word)?;
        Some((word, 1 << (nr % Self::IN_A_WORD)))
    }
}

/// A page that **nobody in the machine can write to**: an image's, or one of the kernel's own file. So what has been published as code
/// once, stays that for every program. A page that somebody can write to is only a [`Frame`], and there nobody can leave out that step.
#[derive(Clone, Copy)]
pub struct ImagePage(Frame);
impl ImagePage {
    pub(crate) fn of_the_kernel(its: Frame) -> ImagePage {
        ImagePage(its)
    }
    pub fn frame(self) -> Frame {
        self.0
    }
    /// Before any entry says that it may be run.
    ///
    /// The bit comes behind the step. So whoever finds it knows that every CPU has heard of this code, and whoever comes at the same
    /// moment and doesn't find it does the step once more.
    pub(crate) fn publish<S: Sys>(self) {
        let Some((word, own)) = S::memory().images.bit_of(self) else {
            return S::A::publish_code(self.0);
        };
        let is_done = word.load(Acquire) & own != 0;
        if !is_done || wrong!(EachProgramPublishesAgain) {
            if wrong!(ItCountsAsPublishedTooEarly) {
                word.fetch_or(own, Release);
            }
            S::A::publish_code(self.0);
            word.fetch_or(own, Release);
        }
    }
}

/// The bytes of one image, which a launch names. All programs of that image use the same ones, so nobody in the machine can
/// write there, and this kernel can't either. They stay for as long as the machine.
///
/// The file may be damaged. So whoever reads a number in it checks that before it's used:
/// [`Tables`](carrick_wire::image::Tables) does.
///
/// Bare: `all` is the packed file's bytes.
#[derive(Clone, Copy)]
pub struct ImageBytes {
    first: Frame,
    all: &'static [u8],
}
impl ImageBytes {
    /// `None` unless it is whole blocks of 2 MiB in the area that the boot record keeps for images.
    ///
    /// Bare: a count of bytes, as the host has sent it.
    ///
    /// # Safety
    /// If all of it is in that area, the host has mapped an image there. A [`Command`](carrick_wire::Command) that names an
    /// image says so, and nobody else knows.
    pub unsafe fn new<S: Sys>(at: Gpa, len: u64) -> Option<ImageBytes> {
        let Range { start, end } = &S::memory().images.room;
        let inside = *start <= at && at.0.checked_add(len)? <= end.0;
        let whole = at.0.is_multiple_of(BLOCK) && len.is_multiple_of(BLOCK) && len > 0;
        if !(inside && whole || wrong!(AnImageLiesAnywhere)) {
            return None;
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
        Some(ImageBytes { first, all })
    }
    /// The same one, and not only one with the same bytes.
    pub(crate) fn is(&self, other: &ImageBytes) -> bool {
        self.first == other.first
    }
    /// Another one for each image of this machine: the number of its first block of 2 MiB in the area for images, from 1 on.
    /// So it's at most 8,192, and says nothing about where the area is.
    ///
    /// Bare: it only tells images apart.
    pub fn number<S: Sys>(&self) -> u64 {
        let first = S::memory().images.room.start.0 / BLOCK;
        let own = self.first.0 / (BLOCK / PAGE as u64);
        if wrong!(AllImagesAreOne) {
            return 1;
        }
        own.saturating_sub(first).saturating_add(1)
    }
    /// For [`PackedHead::tables`](carrick_wire::image::PackedHead::tables).
    ///
    /// Bare: a count of bytes, as the packed file has it.
    pub fn file_len(&self) -> u64 {
        self.all.len() as u64
    }
    /// `None` if any of it is behind the end of this image, because a [`Piece`] doesn't say which image it's from.
    ///
    /// Only `carrick-files` calls it. Everybody else asks that crate for a file.
    ///
    /// Bare: bytes, as the packed file has them.
    pub fn piece(&self, what: Piece) -> Option<&'static [u8]> {
        let end = what.at().checked_add(what.len())?;
        if wrong!(APieceEndsAnywhere) {
            return self.all.get(index(what.at())..);
        }
        self.all.get(index(what.at())..index(end))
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
        inside.then(|| ImagePage(Frame(self.first.0 + at / PAGE as u64)))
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
        let rest = self.all.get(index(end)..index(end.checked_add(rest)?))?;
        let (words, bytes) = rest.as_chunks::<8>();
        let zeros = words.iter().all(|word| *word == [0; 8]) && bytes.iter().all(|byte| *byte == 0);
        (!zeros && !wrong!(ARestIsntLookedAt)).then_some(index(its))
    }
}
