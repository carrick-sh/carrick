//! Memory that a program, another CPU or the host may be writing right now.
#![expect(clippy::indexing_slicing, clippy::host_endian_bytes, reason = "with `bytes`, the mechanism itself")]
use crate::Record;
use core::{
    cell::Cell,
    marker::PhantomData,
    ptr::NonNull,
    sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed},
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
    /// For a copy that this type can't do itself, such as the CPU's own to and from a program. Whoever
    /// uses it answers for the rule above: no reference to plain bytes.
    pub const fn as_ptr(&self) -> NonNull<u8> {
        self.at
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// The lengths must match, here and below.
    pub fn copy_to(&self, out: &mut [u8]) {
        assert_eq!(self.len, out.len());
        let mut i = 0;
        while i < self.len {
            if let Some(word) = self.view::<AtomicU64>(i) {
                out[i..i + 8].copy_from_slice(&word.load(Relaxed).to_ne_bytes());
                i += 8;
            } else {
                out[i] = self.byte(i).load(Relaxed);
                i += 1;
            }
        }
    }
    pub fn copy_from(&self, src: &[u8]) {
        assert_eq!(self.len, src.len());
        let mut i = 0;
        while i < self.len {
            if let (Some(word), Some(new)) = (self.view::<AtomicU64>(i), src[i..].first_chunk()) {
                word.store(u64::from_ne_bytes(*new), Relaxed);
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
        assert_eq!(self.len, to.len);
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
    pub fn read<T: Record>(&self, at: usize) -> Option<T> {
        let there = self.part(at, size_of::<T>())?;
        Some(crate::bytes::filled(|to| there.copy_to(to)))
    }
    pub fn write<T: Record>(&self, at: usize, record: &T) -> Option<()> {
        self.part(at, size_of::<T>()).map(|there| there.copy_from(crate::bytes_of(record)))
    }
    pub fn part(&self, at: usize, len: usize) -> Option<Racy<'a>> {
        (at.checked_add(len)? <= self.len).then(|| Racy {
            // SAFETY: inside.
            at: unsafe { self.at.add(at) },
            len,
            life: PhantomData,
        })
    }
    /// What lies `at` bytes in. `None` if it isn't aligned, or doesn't fit.
    pub fn view<T: Atomics>(&self, at: usize) -> Option<&'a T> {
        if at.checked_add(size_of::<T>())? > self.len {
            return None;
        }
        // SAFETY: inside.
        let there = unsafe { self.at.add(at) }.cast::<T>();
        if !there.is_aligned() {
            return None;
        }
        // SAFETY: mapped for `'a`, aligned, and all of it may change while it is borrowed.
        Some(unsafe { there.as_ref() })
    }
    fn byte(&self, at: usize) -> &'a AtomicU8 {
        crate::must(self.view(at), "inside, and a byte is always aligned")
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
unsafe impl Atomics for AtomicU32 {}
// SAFETY: as above.
unsafe impl Atomics for AtomicU64 {}
