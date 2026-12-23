//! Free memory, linked through itself, and the poison in the rest of it.
use carrick_wire::{check, wrong};
use core::ptr::NonNull;

/// The first bytes of a free piece.
struct Link {
    next: Option<NonNull<Link>>,
    before: Option<NonNull<Link>>,
    /// Bare: a sum over the two links, only to compare with another.
    seal: usize,
}
impl Link {
    /// Bare: a sum over the two links, only to compare with another.
    fn seal(&self) -> usize {
        let at = |link: Option<NonNull<Link>>| link.map_or(0, |link| link.addr().get());
        at(self.next) ^ at(self.before).rotate_left(32) ^ POISON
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
    pub(crate) fn pop(&mut self) -> Option<NonNull<u8>> {
        let piece = self.first?.cast();
        // SAFETY: it is the first.
        unsafe { self.unlink(piece) };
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

const POISON: usize = 0xf4ee_dead_f4ee_dead;
const WRITTEN: &str = "PAGE: somebody wrote to memory after it was given back";

/// Fills what nobody has, so that whoever still writes there is found out. Only in test builds.
///
/// # Safety
/// The `len` bytes from `piece` are the caller's, and both are multiples of 8.
///
/// Bare: a count of bytes.
pub(crate) unsafe fn poison(piece: NonNull<u8>, len: usize) {
    if cfg!(debug_assertions) {
        for i in (0..len).step_by(8) {
            // SAFETY: the caller's.
            unsafe { piece.add(i).cast().write(POISON) }
        }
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
        for i in (0..len).step_by(8) {
            #[expect(clippy::disallowed_methods, reason = "it looks for a wrong write")]
            // SAFETY: the caller's.
            let word = unsafe { piece.add(i).cast::<usize>().read_volatile() };
            check(word == POISON, WRITTEN)
        }
    }
}
