//! Which stretches of the images somebody has wanted, so that the host hears of each once.
#![expect(
    clippy::disallowed_types,
    reason = "a bit's partner is the host, which looks at no memory of ours for it"
)]
use crate::{ImageBytes, Sys};
use carrick_arch::{Arch, Frame, Hears, PAGE};
use carrick_sync::{At, SizeL};
use carrick_wire::{
    Count, Gpa,
    image::{FileBytes, Soon},
    must, wrong,
};
use core::{
    marker::PhantomData,
    ops::Range,
    slice,
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
};

/// A hypervisor brings a page of an image when a CPU first uses it, and each of those costs a trip out of the machine. So the
/// kernel says at the first use of a [stretch](Soon) that it will want more of it, and a host that can brings the whole stretch.
///
/// The bits belong to the machine, as the images do. So a fork, another container and a program that is started again find what
/// has come already.
///
/// A bit stays set for good. If the host needs its memory and drops pages of a stretch later, nobody asks again, and they come back one by
/// one. That is right, and only slower.
pub(crate) struct Wanted<S: Sys> {
    /// A bit for each stretch that somebody has asked for. Whoever sets it asks, so nobody else does.
    asked: &'static [AtomicU64],
    /// The host has said that it always brings one page after the other.
    in_vain: AtomicBool,
    _sys: PhantomData<fn() -> S>,
}
impl<S: Sys> Wanted<S> {
    /// How many bytes [`new`](Wanted::new) wants: whole pages.
    pub(crate) const TABLE: usize = Soon::MANY.div_ceil(8 * PAGE) * PAGE;
    /// # Safety
    /// The `TABLE` bytes from `table` on are frames of RAM that nobody else uses, ever, and they are zero.
    #[expect(
        clippy::disallowed_methods,
        reason = "a table of our own, not bytes that mean something"
    )]
    pub(crate) unsafe fn new(table: Gpa) -> Wanted<S> {
        let first = S::A::window(Frame(table.0 / PAGE as u64)).cast::<AtomicU64>();
        Wanted {
            // SAFETY: the caller's. Zero is a word.
            asked: unsafe { slice::from_raw_parts(first.as_ptr(), Self::TABLE / 8) },
            in_vain: AtomicBool::new(false),
            _sys: PhantomData,
        }
    }
    /// Somebody will use this place, and more around it. It says so to the host, unless somebody has. A place outside the
    /// images is none of its business.
    ///
    /// The host does its work on this CPU meanwhile. So nobody has a lock here but a file's position and its [turn](SizeL), for whoever writes to one
    /// file what is in another one. Only those wait for it who want the same file.
    pub(crate) fn soon(&self, _: &mut At<'_, SizeL>, images: &Range<Gpa>, place: Gpa) {
        if self.in_vain.load(Relaxed) {
            return;
        }
        let Some(which) = Soon::with(images, place) else {
            return;
        };
        let number = which.number();
        let word = must(
            self.asked.get(number as usize / 64),
            "the table has all of the area for images",
        );
        let bit = 1 << (number % 64);
        #[cfg(carrick_planted)]
        if wrong!(TheBitComesAfterTheAnswer) {
            if word.load(Relaxed) & bit == 0 && S::A::wanted_soon(which) == Hears::ThisOne {
                S::count(Count::WantedSoon);
                word.fetch_or(bit, Relaxed);
            }
            return;
        }
        if word.fetch_or(bit, Relaxed) & bit != 0 && !wrong!(EachUseAsksAgain) {
            return;
        }
        match S::A::wanted_soon(which) {
            Hears::ThisOne => S::count(Count::WantedSoon),
            Hears::Nothing => self.in_vain.store(!wrong!(AskedInVainForEver), Relaxed),
        }
    }
}
impl ImageBytes {
    /// Before somebody reads so many bytes of a file.
    ///
    /// Bare: a place in the file, and a count of bytes.
    pub fn wanted_soon<S: Sys>(
        &self,
        at: &mut At<'_, SizeL>,
        file: FileBytes,
        from: u64,
        len: usize,
    ) {
        let start = (self.first().start().0)
            .saturating_add(file.piece().at())
            .saturating_add(from);
        let end = start.saturating_add(len as u64);
        let mut place = start;
        while place < end {
            S::memory().wanted_soon(at, Gpa(place));
            if wrong!(ALongReadNamesItsBeginning) {
                break;
            }
            // The first byte of the next stretch.
            place = (place / Soon::LEN)
                .saturating_add(1)
                .saturating_mul(Soon::LEN)
        }
    }
}
