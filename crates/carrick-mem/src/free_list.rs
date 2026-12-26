//! Free memory, linked through itself, and the poison in the rest of it.
use carrick_wire::{check, low_byte, wrong};
use core::{ptr::NonNull, slice};

/// The first bytes of a free piece.
struct Link {
    next: Option<NonNull<Link>>,
    before: Option<NonNull<Link>>,
    /// Bare: a sum over the two links, only to compare with another.
    seal: usize,
}
impl Link {
    /// Memory that is all poison has no whole link. So a piece that has left its list isn't taken for one that is there.
    ///
    /// Bare: a sum over the two links, only to compare with another.
    fn seal(&self) -> usize {
        let at = |link: Option<NonNull<Link>>| link.map_or(0, |link| link.addr().get());
        at(self.next) ^ at(self.before).rotate_left(32) ^ !POISON
    }
    fn is_whole(&self) -> bool {
        self.seal == self.seal()
    }
}

/// Free pieces of one size. The one that came last goes first, because it may still be in a cache.
pub(crate) struct FreeList {
    first: Option<NonNull<Link>>,
}
// SAFETY: a free piece belongs to nobody else, so whoever has the list has them all.
unsafe impl Send for FreeList {}
impl FreeList {
    /// What a piece must have room for.
    pub(crate) const LINK: usize = size_of::<Link>();
    pub(crate) const fn new() -> FreeList {
        FreeList { first: None }
    }
    /// # Safety
    /// `piece` has room for a link and is aligned to 8 bytes, and nobody else uses it until it is off
    /// the list.
    pub(crate) unsafe fn push(&mut self, piece: NonNull<u8>) {
        let piece = piece.cast::<Link>();
        // SAFETY: the caller's.
        unsafe { write(piece, self.first, None) };
        if let Some(second) = self.first.replace(piece) {
            let next = read(second).next;
            let before = (!wrong!(ANewPieceIsUnknownToTheNext)).then_some(piece);
            // SAFETY: it is on the list.
            unsafe { write(second, next, before) }
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.first.is_none()
    }
    /// First piece on the list, without unlinking it.
    pub(crate) fn first(&self) -> Option<NonNull<u8>> {
        self.first.map(NonNull::cast)
    }
    pub(crate) fn pop(&mut self) -> Option<NonNull<u8>> {
        let piece = self.first?.cast();
        // SAFETY: it is the first.
        unsafe { self.unlink(piece) };
        Some(piece)
    }
    /// Pops the first piece of a clean (zeroed) list and zeroes its link bytes in every build.
    pub(crate) fn pop_clean(&mut self) -> Option<NonNull<u8>> {
        let piece = self.first?.cast();
        // SAFETY: it is the first.
        unsafe { self.unlink_clean(piece) };
        Some(piece)
    }
    /// # Safety
    /// `piece` is on this list.
    pub(crate) unsafe fn unlink(&mut self, piece: NonNull<u8>) {
        let Link { next, before, .. } = read(piece.cast());
        // SAFETY: neighbours on the list are free pieces too.
        unsafe {
            match before {
                Some(before) => write(before, next, read(before).before),
                None => self.first = next,
            }
            if let Some(next) = next {
                write(next, read(next).next, before)
            }
            poison(piece, Self::LINK)
        }
    }
    /// Like [`unlink`](FreeList::unlink), for a clean piece whose bytes outside the link are zeros.
    /// Zeroes the link bytes in every build so the returned or coalesced piece stays all zeros.
    ///
    /// # Safety
    /// `piece` is on this list.
    pub(crate) unsafe fn unlink_clean(&mut self, piece: NonNull<u8>) {
        let Link { next, before, .. } = read(piece.cast());
        // SAFETY: neighbours on the list are free pieces too.
        unsafe {
            match before {
                Some(before) => write(before, next, read(before).before),
                None => self.first = next,
            }
            if let Some(next) = next {
                write(next, read(next).next, before)
            }
            if !wrong!(StockLinkNotCleared) {
                piece.write_bytes(0, Self::LINK)
            }
        }
    }
    /// The first piece on the list for which `matches` says yes.
    pub(crate) fn find(&self, mut matches: impl FnMut(NonNull<u8>) -> bool) -> Option<NonNull<u8>> {
        let mut next = self.first;
        while let Some(piece) = next {
            let link = read(piece);
            if matches(piece.cast()) {
                return Some(piece.cast());
            }
            next = link.next;
        }
        None
    }
    /// Shows `each` all that are on the list, and says how many there are. Unlike the others, this doesn't
    /// stop at a broken link.
    ///
    /// Bare: a count of pieces.
    pub(crate) fn walk(
        &self,
        mut each: impl FnMut(NonNull<u8>) -> Result<(), &'static str>,
    ) -> Result<usize, &'static str> {
        let (mut before, mut next, mut n) = (None, self.first, 0);
        while let Some(piece) = next {
            let link = look(piece);
            // Each names the one before it, so the way never leads back to where it has been.
            if !link.is_whole() || link.before != before {
                return Err(WRITTEN);
            }
            each(piece.cast())?;
            (before, next) = (Some(piece), link.next);
            n += 1;
        }
        Ok(n)
    }
}
#[expect(
    clippy::disallowed_methods,
    reason = "what `write` wrote there, or somebody who mustn't"
)]
fn look(piece: NonNull<Link>) -> Link {
    // SAFETY: only for pieces on a list. A link stays there until the piece is off it.
    unsafe { piece.read_volatile() }
}
fn read(piece: NonNull<Link>) -> Link {
    let link = look(piece);
    check(link.is_whole(), WRITTEN);
    link
}
/// # Safety
/// `piece` is on a list, or about to be.
unsafe fn write(piece: NonNull<Link>, next: Option<NonNull<Link>>, before: Option<NonNull<Link>>) {
    let mut link = Link {
        next,
        before,
        seal: 0,
    };
    link.seal = link.seal();
    // SAFETY: the caller's.
    unsafe { piece.write(link) }
}

/// All its bytes are the same, so that one call fills a whole run. No pointer looks like it.
const POISON: usize = 0xf4f4_f4f4_f4f4_f4f4;
const WRITTEN: &str = "PAGE: somebody wrote to memory after it was given back";

/// Fills what nobody has, so that whoever still writes there is found out. Only in test builds.
///
/// # Safety
/// The `len` bytes from `piece` are the caller's, and both are multiples of 8.
///
/// Bare: a count of bytes.
pub(crate) unsafe fn poison(piece: NonNull<u8>, len: usize) {
    if cfg!(debug_assertions) {
        // SAFETY: the caller's.
        unsafe { piece.write_bytes(low_byte(POISON as u64), len) }
    }
}
/// Nobody has written there since. Before anything else is, and only in test builds.
///
/// # Safety
/// As for [`poison`], which filled it.
///
/// Bare: a count of bytes.
pub(crate) unsafe fn check_poison(piece: NonNull<u8>, len: usize) {
    if cfg!(debug_assertions) {
        let (first, n) = (piece.cast::<usize>(), len / size_of::<usize>());
        #[expect(clippy::disallowed_methods, reason = "it looks for a wrong write")]
        // SAFETY: the caller's.
        let words = unsafe { slice::from_raw_parts(first.as_ptr(), n) };
        // Each word is as the one before it. Miri compares all of them at once, and takes minutes one by one.
        let whole = match (words.split_first(), words.split_last()) {
            (Some((first, rest)), Some((_, most))) => *first == POISON && rest == most,
            _ => true,
        };
        check(whole, WRITTEN)
    }
}
/// Nobody has written to a stocked piece. Only in test builds.
///
/// # Safety
/// The `len` bytes from `piece` are the caller's, and both are multiples of 8.
///
/// Bare: a count of bytes.
pub(crate) unsafe fn check_zeros(piece: NonNull<u8>, len: usize) {
    if cfg!(debug_assertions) {
        let (first, n) = (piece.cast::<usize>(), len / size_of::<usize>());
        #[expect(clippy::disallowed_methods, reason = "it looks for a wrong write")]
        // SAFETY: the caller's.
        let words = unsafe { slice::from_raw_parts(first.as_ptr(), n) };
        // Each word is as the one before it. Miri compares all of them at once, and takes minutes one by one.
        let whole = match (words.split_first(), words.split_last()) {
            (Some((first, rest)), Some((_, most))) => *first == 0 && rest == most,
            _ => true,
        };
        check(whole, "PAGE: a stocked frame wasn't zero")
    }
}
