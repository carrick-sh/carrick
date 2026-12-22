//! Memory that a program, another CPU or the host may be writing right now.
use core::{cell::Cell, marker::PhantomData, ptr::NonNull, sync::atomic::AtomicU32};

/// Bytes that somebody else may be changing. No method returns a reference to plain bytes, so
/// nothing can be checked in place and then used. Copy it out once, and look at the copy.
///
/// Copies are volatile or in assembly, because an ordinary copy would still be a data race in Rust.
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
        todo!()
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// The lengths must match, here and below.
    pub fn copy_to(&self, out: &mut [u8]) {
        todo!()
    }
    pub fn copy_from(&self, src: &[u8]) {
        todo!()
    }
    pub fn move_to(&self, to: &Racy<'_>) {
        todo!()
    }
    /// `None` if it isn't aligned, or doesn't fit.
    pub fn word(&self, at: usize) -> Option<&'a AtomicU32> {
        todo!()
    }
}
