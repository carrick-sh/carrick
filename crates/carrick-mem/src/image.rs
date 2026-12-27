//! The packed images that the host has mapped.
use crate::Sys;
use carrick_arch::{Arch, Frame, PAGE, Pages};
use carrick_wire::{
    Gpa,
    image::{BLOCK, FileBytes, Piece},
    index, wrong,
};
use core::{ops::Range, slice};

/// A page of a file or of an object, counted from 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageNr(pub u64);
impl PageNr {
    /// So many pages further on. No object is as long as the highest number, so that's behind the end of each.
    pub(crate) fn behind(self, Pages(n): Pages) -> PageNr {
        PageNr(self.0.saturating_add(n as u64))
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
        let Range { start, end } = &S::memory().images;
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
    /// Its first page. No other image of this machine has that, and one with the same bytes is another one.
    pub(crate) fn first(&self) -> Frame {
        self.first
    }
    /// Another one for each image of this machine: the number of its first block of 2 MiB in the area for images, from 1 on.
    /// So it's at most 8,192, and says nothing about where the area is.
    ///
    /// Bare: it only tells images apart.
    pub fn number<S: Sys>(&self) -> u64 {
        let first = S::memory().images.start.0 / BLOCK;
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
    pub fn frame(&self, file: FileBytes, page: PageNr) -> Option<Frame> {
        let file = file.piece();
        let pages = file.len().div_ceil(PAGE as u64);
        if page >= PageNr(pages) && !wrong!(AFileGoesOnForEver) {
            return None;
        }
        let at = (page.0.checked_mul(PAGE as u64)?).checked_add(file.at())?;
        let inside = at.checked_add(PAGE as u64)? <= self.file_len();
        inside.then(|| Frame(self.first.0 + at / PAGE as u64))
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

/// Scratch, an experiment, and x86-64 alone: whoever is the first to use 256 KiB of an image asks the host to bring all of that in.
static ZZ_ASKED: [core::sync::atomic::AtomicU64; 1024] = [const { core::sync::atomic::AtomicU64::new(0) }; 1024];
const ZZ_ON: bool = option_env!("ZZ_ASKS").is_some();
pub fn zz_ask(from: u64, len: u64, images: u64) {
    if !ZZ_ON || len == 0 {
        return;
    }
    for piece in from >> 18..=(from + len - 1) >> 18 {
        let nr = piece - (images >> 18);
        let (word, bit) = (&ZZ_ASKED[index(nr / 64) % 1024], 1u64 << (nr % 64));
        use core::sync::atomic::Ordering::Relaxed;
        if word.load(Relaxed) & bit == 0 && word.fetch_or(bit, Relaxed) & bit == 0 {
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            // SAFETY: the host takes it as advice and changes nothing here.
            unsafe {
                core::arch::asm!("out 0x18, eax", in("eax") piece as u32)
            }
        }
    }
}
/// Scratch: for bytes of an image where they are in the window.
pub fn zz_ask_bytes<S: Sys>(bytes: &[u8]) {
    let images = S::memory().images.start.0;
    let first = S::A::window(Frame(images / PAGE as u64)).as_ptr() as u64;
    zz_ask(images + (bytes.as_ptr() as u64 - first), bytes.len() as u64, images)
}
