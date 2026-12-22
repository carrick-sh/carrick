//! Memory that a program, another CPU or the host may be writing right now.
use core::{
    cell::Cell,
    marker::PhantomData,
    ptr::NonNull,
    sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed},
};

/// Bytes that somebody else may be changing. No method returns a reference to plain bytes, so
/// nothing can be checked in place and then used. Copy it out once, and look at the copy.
///
/// Copies are atomic or in assembly, because an ordinary or volatile copy would still be a data
/// race in Rust. Eight bytes that are aligned here arrive together. There is no order between any
/// two of them: whoever needs one reads a [`word`](Racy::word) first, or writes it last.
#[derive(Clone, Copy)]
pub struct Racy<'a> {
    at: NonNull<u8>,
    len: usize,
    life: PhantomData<&'a Cell<u8>>,
}

impl<'a> Racy<'a> {
    /// # Safety
    /// The bytes stay mapped, readable and writable for `'a`, and no reference to them exists.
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
    /// The lengths must match, here and below.
    pub fn copy_to(&self, out: &mut [u8]) {
        assert_eq!(self.len, out.len());
        let mut i = 0;
        while i < self.len {
            if let Some(word) = self.cell::<AtomicU64>(i) {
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
            if let (Some(word), Some(new)) = (self.cell::<AtomicU64>(i), src[i..].first_chunk()) {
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
            if let (Some(from), Some(to)) = (self.cell::<AtomicU64>(i), to.cell::<AtomicU64>(i)) {
                to.store(from.load(Relaxed), Relaxed);
                i += 8;
            } else {
                to.byte(i).store(self.byte(i).load(Relaxed), Relaxed);
                i += 1;
            }
        }
    }
    /// `None` if it isn't aligned, or doesn't fit.
    pub fn word(&self, at: usize) -> Option<&'a AtomicU32> {
        self.cell(at)
    }
    fn byte(&self, at: usize) -> &'a AtomicU8 {
        self.cell(at).expect("inside, and a byte is always aligned")
    }
    fn cell<T: Atomic>(&self, at: usize) -> Option<&'a T> {
        if at.checked_add(size_of::<T>())? > self.len {
            return None;
        }
        // SAFETY: inside.
        let cell = unsafe { self.at.add(at) }.cast::<T>();
        if !cell.is_aligned() {
            return None;
        }
        // SAFETY: mapped for `'a`, aligned, and an atomic may change while it is borrowed.
        Some(unsafe { cell.as_ref() })
    }
}

/// Any bytes make one, and it may change while it is borrowed.
trait Atomic {}
impl Atomic for AtomicU8 {}
impl Atomic for AtomicU32 {}
impl Atomic for AtomicU64 {}
