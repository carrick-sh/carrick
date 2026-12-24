//! Memory that a program, another CPU or the host may be writing right now.
#![expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "this is where bytes are copied by hand, so that nobody else has to"
)]
use crate::{Record, bytes::filled, bytes_of, check, must};
use core::{
    cell::Cell,
    marker::PhantomData,
    ptr::NonNull,
    sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering::Relaxed},
};

/// Bytes that somebody else may be changing. No method returns a reference to plain bytes, so
/// nothing can be checked in place and then used. Copy it out once, and look at the copy.
///
/// Copies use relaxed atomics, avoiding plain non-atomic data races. Eight bytes that are aligned
/// here arrive together. There is no order between any two of them: whoever needs one takes a
/// [`view`](Racy::view) of a number, and reads it first or writes it last.
///
/// # Known limit (#4421)
/// By Rust's rules, two unsynchronized atomic accesses of different sizes to the same bytes (such
/// as an `AtomicU32` write overlapping an `AtomicU64` copy, or two unaligned overlapping copies)
/// are undefined behaviour unless all are reads. Miri rejects that pair (`must use the same access
/// size`), though single-size tests pass under Miri. On current compilers and hardware these
/// accesses compile to plain moves with no known harmful case; replacing them with assembly copies
/// is tracked in #4421.
#[derive(Clone, Copy)]
pub struct Racy<'a> {
    at: NonNull<u8>,
    len: usize,
    life: PhantomData<&'a Cell<u8>>,
}

const LENGTHS: &str = "a copy from one length to another";

impl<'a> Racy<'a> {
    /// # Safety
    /// The bytes stay mapped, readable and writable for `'a`. No reference to them exists, except to
    /// [`Atomics`].
    pub const unsafe fn new(at: NonNull<u8>, len: usize) -> Racy<'a> {
        Racy {
            at,
            len,
            life: PhantomData,
        }
    }
    /// Private bytes, to copy into or out of.
    pub fn of(bytes: &'a mut [u8]) -> Racy<'a> {
        let len = bytes.len();
        // SAFETY: borrowed for `'a`, and by nobody else.
        unsafe { Racy::new(NonNull::from(bytes).cast(), len) }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// For the CPU's own copy to and from a program. Whoever uses it says why nobody has a reference
    /// to what is there.
    pub const fn as_ptr(&self) -> NonNull<u8> {
        self.at
    }
    /// The lengths must match, here and below.
    pub fn copy_to(&self, out: &mut [u8]) {
        check(self.len == out.len(), LENGTHS);
        let mut i = 0;
        while i < self.len {
            if let Some(word) = self.view::<AtomicU64>(i)
                && !crate::wrong!(WordsInPieces)
            {
                out[i..i + 8].copy_from_slice(bytes_of(&word.load(Relaxed)));
                i += 8;
            } else {
                out[i] = self.byte(i).load(Relaxed);
                i += 1;
            }
        }
    }
    pub fn copy_from(&self, src: &[u8]) {
        check(self.len == src.len(), LENGTHS);
        let mut i = 0;
        while i < self.len {
            if let (Some(word), Some(new)) =
                (self.view::<AtomicU64>(i), src[i..].first_chunk::<8>())
            {
                word.store(filled(|to| to.copy_from_slice(new)), Relaxed);
                i += 8;
            } else {
                self.byte(i).store(src[i], Relaxed);
                i += 1;
            }
        }
    }
    /// Words arrive together only if both sides line up. If the two overlap, what arrives is some
    /// mix of old and new bytes.
    pub fn move_to(&self, to: &Racy<'_>) {
        check(self.len == to.len, LENGTHS);
        let mut i = 0;
        while i < self.len {
            if let (Some(from), Some(to)) = (self.view::<AtomicU64>(i), to.view::<AtomicU64>(i)) {
                to.store(from.load(Relaxed), Relaxed);
                i += 8;
            } else {
                to.byte(i).store(self.byte(i).load(Relaxed), Relaxed);
                i += 1;
            }
        }
    }
    /// A copy of the record that lies `at` bytes in, however it's aligned. `None` if it doesn't fit.
    ///
    /// The bytes may change while it copies, so the record can be part old and part new. But what
    /// you check is what you use. If nothing orders you and whoever writes, both must use the same
    /// place and the same length (#4421).
    pub fn read<T: Record>(&self, at: usize) -> Option<T> {
        let there = self.part(at, size_of::<T>())?;
        Some(filled(|to| there.copy_to(to)))
    }
    /// `None` if it doesn't fit, and then it hasn't written anything.
    ///
    /// If nothing orders you and whoever else reads or writes there, all must use the same place and
    /// the same length (#4421).
    #[must_use]
    pub fn write<T: Record>(&self, at: usize, record: &T) -> Option<()> {
        self.part(at, size_of::<T>())?.copy_from(bytes_of(record));
        Some(())
    }
    /// The `len` bytes that lie `at` bytes in. `None` if they aren't all inside.
    pub fn part(&self, at: usize, len: usize) -> Option<Racy<'a>> {
        if at.checked_add(len)? > self.len {
            return None;
        }
        // SAFETY: inside, so whatever holds for all of it holds for the part.
        Some(unsafe { Racy::new(self.at.add(at), len) })
    }
    /// What lies `at` bytes in. `None` if it isn't aligned, or doesn't fit.
    pub fn view<T: Atomics>(&self, at: usize) -> Option<&'a T> {
        let there = self.part(at, size_of::<T>())?.at.cast::<T>();
        if !there.is_aligned() {
            return None;
        }
        // SAFETY: mapped for `'a`, aligned, and all of it may change while it is borrowed.
        Some(unsafe { there.as_ref() })
    }
    fn byte(&self, at: usize) -> &'a AtomicU8 {
        must(self.view(at), "a byte lies outside the memory it is in")
    }
}

/// Memory that both sides may use at once, because every byte of it belongs to an atomic.
///
/// # Safety
/// So it is, padding included, and `repr(C)` or `repr(transparent)` fixes the layout. Whatever the
/// other side writes is a value.
pub unsafe trait Atomics: Sync {}
// SAFETY: it is one.
unsafe impl Atomics for AtomicU8 {}
// SAFETY: as above.
unsafe impl Atomics for AtomicU16 {}
// SAFETY: as above.
unsafe impl Atomics for AtomicU32 {}
// SAFETY: as above.
unsafe impl Atomics for AtomicU64 {}
