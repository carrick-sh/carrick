//! The host backing of one guest frame, vouched for by its memory provider,
//! from which a soft CPU's exclusive-granule table performs a `LoadExclusive`
//! read in place (#4168).

use carrick_guest_arch::FrameGpa;
use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64};

use crate::tlb::PAGE_SIZE_4K_USIZE;

/// One guest frame's live 4 KiB host backing, bound to backing lifetime `'m`
/// and to the frame it backs.
///
/// Only the guest-memory provider can vouch that a host page backs a frame,
/// so the constructor is `unsafe`; safe code cannot fabricate one:
///
/// ```compile_fail,E0133
/// use core::ptr::NonNull;
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softmmu::{ExclusiveFrame, PAGE_SIZE_4K_USIZE};
///
/// let mut buf = [0u8; PAGE_SIZE_4K_USIZE];
/// let _ = ExclusiveFrame::new(FrameGpa::new(0x1000), NonNull::from(&mut buf));
/// ```
///
/// It is neither `Copy` nor `Clone`:
///
/// ```compile_fail,E0599
/// fn dup(frame: carrick_softmmu::ExclusiveFrame<'_>) {
///     let _ = frame.clone();
/// }
/// ```
#[derive(Debug)]
pub struct ExclusiveFrame<'m> {
    frame: FrameGpa,
    page: NonNull<[u8; PAGE_SIZE_4K_USIZE]>,
    _backing: PhantomData<&'m [u8; PAGE_SIZE_4K_USIZE]>,
}

impl<'m> ExclusiveFrame<'m> {
    /// Vouch that `page` backs guest frame `frame`.
    ///
    /// # Safety
    ///
    /// `page` is the start of the live host backing of guest frame `frame`,
    /// readable for all of `'m`, and every concurrent writer of its bytes
    /// either holds the guest's exclusive-granule table lock for them or
    /// writes them atomically with the access's own width.
    #[must_use]
    pub const unsafe fn new(frame: FrameGpa, page: NonNull<[u8; PAGE_SIZE_4K_USIZE]>) -> Self {
        Self {
            frame,
            page,
            _backing: PhantomData,
        }
    }

    /// The guest frame this page backs.
    #[must_use]
    pub const fn frame(&self) -> FrameGpa {
        self.frame
    }

    /// The `N`-byte cell at `offset`, when it lies in the page and is
    /// naturally aligned on the host.
    fn cell<const N: usize>(&self, offset: usize) -> Option<*const u8> {
        let end = offset.checked_add(N)?;
        let at = self.page.as_ptr().cast::<u8>().wrapping_add(offset);
        (end <= PAGE_SIZE_4K_USIZE && (at as usize).is_multiple_of(N)).then_some(at.cast_const())
    }

    /// The byte at `offset`.
    #[must_use]
    pub fn u8_at(&self, offset: usize) -> Option<&AtomicU8> {
        // SAFETY: in bounds of the vouched page, which stays live for `'m`,
        // and every concurrent writer synchronizes as `new` requires.
        self.cell::<1>(offset)
            .map(|at| unsafe { &*at.cast::<AtomicU8>() })
    }

    /// The naturally aligned halfword at `offset`.
    #[must_use]
    pub fn u16_at(&self, offset: usize) -> Option<&AtomicU16> {
        // SAFETY: as `u8_at`, and `cell` checked host alignment.
        self.cell::<2>(offset)
            .map(|at| unsafe { &*at.cast::<AtomicU16>() })
    }

    /// The naturally aligned word at `offset`.
    #[must_use]
    pub fn u32_at(&self, offset: usize) -> Option<&AtomicU32> {
        // SAFETY: as `u16_at`.
        self.cell::<4>(offset)
            .map(|at| unsafe { &*at.cast::<AtomicU32>() })
    }

    /// The naturally aligned doubleword at `offset`.
    #[must_use]
    pub fn u64_at(&self, offset: usize) -> Option<&AtomicU64> {
        // SAFETY: as `u16_at`.
        self.cell::<8>(offset)
            .map(|at| unsafe { &*at.cast::<AtomicU64>() })
    }
}
