//! Per-CPU direct-mapped L1 software TLB (`read`, `write`, `exec` planes).
//!
//! Each plane holds `1024` 16-byte [`SoftTlbEntry`] records indexed by `(va >> 12) & 0x3ff`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::size_of;
use core::ptr::NonNull;

use crate::domains::{
    Access, Cpl, CpuAccessMode, GuestVa, PAGE_BASE_MASK_4K, PAGE_SHIFT_4K, PAGE_SIZE_4K, X86Page4K,
    crosses_page_4k, page_base_4k,
};
use crate::placement::{HostVa, host_page_base_4k};

pub const PAGE_SIZE_4K_USIZE: usize = PAGE_SIZE_4K as usize;

pub const SOFT_TLB_BITS: u32 = 10;
pub const SOFT_TLB_ENTRIES: usize = 1 << SOFT_TLB_BITS;
pub const SOFT_TLB_INDEX_MASK: usize = SOFT_TLB_ENTRIES - 1;
pub const TLB_TAG_INVALID: u64 = u64::MAX;
pub const TLB_TAG_CPL3_BIT: u64 = 1 << 0;
pub const TLB_TAG_AC_BIT: u64 = 1 << 1;
pub const TLB_TAG_WP_OFF_BIT: u64 = 1 << 2;
pub const TLB_TAG_SMEP_OFF_BIT: u64 = 1 << 3;
pub const TLB_TAG_SMAP_OFF_BIT: u64 = 1 << 4;
pub const TLB_TAG_NXE_OFF_BIT: u64 = 1 << 5;
pub const TLB_TAG_MODE_MASK: u64 = TLB_TAG_CPL3_BIT
    | TLB_TAG_AC_BIT
    | TLB_TAG_WP_OFF_BIT
    | TLB_TAG_SMEP_OFF_BIT
    | TLB_TAG_SMAP_OFF_BIT
    | TLB_TAG_NXE_OFF_BIT;

/// Single 16-byte direct-mapped software TLB entry.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoftTlbEntry {
    pub tag: u64,
    pub addend: u64,
}

impl SoftTlbEntry {
    pub const SIZE: usize = size_of::<Self>();
    pub const TAG_OFFSET: usize = 0;
    pub const ADDEND_OFFSET: usize = size_of::<u64>();
    pub const INVALID: Self = Self {
        tag: TLB_TAG_INVALID,
        addend: 0,
    };
    pub const fn is_valid(self) -> bool {
        self.tag != TLB_TAG_INVALID
    }
    pub const fn va_page(self) -> u64 {
        self.tag & PAGE_BASE_MASK_4K
    }
    pub const fn translate(self, va: GuestVa) -> usize {
        va.raw().wrapping_add(self.addend) as usize
    }
}

impl Default for SoftTlbEntry {
    fn default() -> Self {
        Self::INVALID
    }
}

/// One 1024-entry direct-mapped TLB plane (`16 KiB`).
///
/// Entries cannot be installed directly from outside `carrick-softmmu` with a
/// raw `HostVa`; inline soft-CPU planes must be populated through the
/// permission-typed, lifetime-bound [`InlineReadLease`] and
/// [`InlineWriteLease`] interfaces:
///
/// ```compile_fail,E0624
/// use carrick_softmmu::{GuestVa, HostVa, SoftTlbPlane};
///
/// let mut plane = SoftTlbPlane::new();
/// let _ = plane.install_page_4k(GuestVa::new(0x1000), HostVa::new(0x2000));
/// ```
#[repr(C, align(64))]
#[derive(Clone, Debug)]
pub struct SoftTlbPlane {
    pub(crate) entries: [SoftTlbEntry; SOFT_TLB_ENTRIES],
}

impl SoftTlbPlane {
    pub const BYTE_SIZE: usize = size_of::<Self>();
    pub const fn new() -> Self {
        Self {
            entries: [SoftTlbEntry::INVALID; SOFT_TLB_ENTRIES],
        }
    }
    pub const fn entries(&self) -> &[SoftTlbEntry; SOFT_TLB_ENTRIES] {
        &self.entries
    }
    pub const fn entry(&self, index: usize) -> SoftTlbEntry {
        self.entries[index]
    }
    /// Base pointer to the contiguous `[SoftTlbEntry; SOFT_TLB_ENTRIES]`
    /// direct-mapped table, shared by x86 and AArch64 inline JIT probes.
    pub const fn entries_ptr(&self) -> *const SoftTlbEntry {
        self.entries.as_ptr()
    }
    /// Install a direct-mapped 4 KiB page translation (`tag = va_page`,
    /// `addend = host_page - va_page`) and return its slot index.
    ///
    /// Crate-private: external callers populate planes only through
    /// permission-typed [`InlineReadLease`] / [`InlineWriteLease`] handles.
    /// Refuses unaligned `va_page` or a null `host_page` without mutating the
    /// plane, preserving the invariant that every valid entry has bit 0 of
    /// `tag` clear (distinct from [`TLB_TAG_INVALID`]).
    pub(crate) fn install_page_4k(&mut self, va_page: GuestVa, host_page: HostVa) -> Option<usize> {
        if (va_page.raw() & crate::domains::PAGE_OFFSET_MASK_4K) != 0 || host_page.raw() == 0 {
            return None;
        }
        let index = SoftTlb::index_for(va_page);
        self.entries[index] = SoftTlbEntry {
            tag: va_page.raw(),
            addend: (host_page.raw() as u64).wrapping_sub(va_page.raw()),
        };
        Some(index)
    }
    /// Invalidate a single direct-mapped slot (no-op if out of range).
    pub(crate) fn invalidate_slot(&mut self, index: usize) {
        if let Some(entry) = self.entries.get_mut(index) {
            *entry = SoftTlbEntry::INVALID;
        }
    }
    pub(crate) fn flush_all(&mut self) {
        self.entries.fill(SoftTlbEntry::INVALID);
    }
}

impl Default for SoftTlbPlane {
    fn default() -> Self {
        Self::new()
    }
}

/// A live, 4 KiB read-only host RAM page loan tied to backing lifetime `'a`.
///
/// Cannot be turned into an [`InlineWritePage`] or installed into an
/// [`InlineWriteLease`]:
///
/// ```compile_fail,E0308
/// use carrick_softmmu::{GuestVa, InlineReadPage, InlineWriteTlbStorage, PAGE_SIZE_4K_USIZE};
///
/// let buf = [0u8; PAGE_SIZE_4K_USIZE];
/// let mut storage = InlineWriteTlbStorage::new();
/// let mut lease = storage.lease();
/// let _ = lease.install_write_page_4k(GuestVa::new(0x1000), InlineReadPage::new(&buf));
/// ```
#[derive(Clone, Copy)]
pub struct InlineReadPage<'a>(&'a [u8; PAGE_SIZE_4K_USIZE]);

impl<'a> InlineReadPage<'a> {
    #[must_use]
    pub const fn new(page: &'a [u8; PAGE_SIZE_4K_USIZE]) -> Self {
        Self(page)
    }

    #[must_use]
    pub const fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }

    #[must_use]
    pub fn host_va(&self) -> HostVa {
        HostVa::from_ptr(self.0.as_ptr())
    }
}

/// A live, 4 KiB exclusive read-write host RAM page loan tied to backing
/// lifetime `'a`.
pub struct InlineWritePage<'a>(&'a mut [u8; PAGE_SIZE_4K_USIZE]);

impl<'a> InlineWritePage<'a> {
    #[must_use]
    pub const fn new(page: &'a mut [u8; PAGE_SIZE_4K_USIZE]) -> Self {
        Self(page)
    }

    #[must_use]
    pub const fn as_read(&self) -> InlineReadPage<'_> {
        InlineReadPage(self.0)
    }

    #[must_use]
    pub const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }

    #[must_use]
    pub fn host_va(&self) -> HostVa {
        HostVa::from_ptr(self.0.as_ptr())
    }
}

/// Permission-typed 4 KiB borrowed host RAM page loan for inline execution.
///
/// A `Read` loan carries `&'a [u8; 4096]` and can never become an
/// [`InlineWritePage`]; only `ReadWrite` carries `&'a mut [u8; 4096]`.
pub enum InlinePage<'a> {
    Read(InlineReadPage<'a>),
    ReadWrite(InlineWritePage<'a>),
}

impl<'a> InlinePage<'a> {
    #[must_use]
    pub const fn read(page: &'a [u8; PAGE_SIZE_4K_USIZE]) -> Self {
        Self::Read(InlineReadPage::new(page))
    }

    #[must_use]
    pub const fn read_write(page: &'a mut [u8; PAGE_SIZE_4K_USIZE]) -> Self {
        Self::ReadWrite(InlineWritePage::new(page))
    }

    #[must_use]
    pub const fn as_read(&self) -> InlineReadPage<'_> {
        match self {
            Self::Read(page) => *page,
            Self::ReadWrite(page) => page.as_read(),
        }
    }

    #[must_use]
    pub fn into_write(self) -> Option<InlineWritePage<'a>> {
        match self {
            Self::Read(_) => None,
            Self::ReadWrite(page) => Some(page),
        }
    }
}

/// Pinned 4 KiB read-only RAM page backing authenticated at an audited `unsafe`
/// memory-provider boundary and bound to backing lifetime `'m`.
///
/// Neither `Copy` nor `Clone`, and invariant in `'m`, so safe code cannot copy
/// or shorten a pinned loan past its backing borrow.
#[derive(Debug, PartialEq, Eq)]
pub struct PinnedReadPage<'m>(
    NonNull<[u8; PAGE_SIZE_4K_USIZE]>,
    PhantomData<fn(&'m ()) -> &'m ()>,
);

impl PinnedReadPage<'_> {
    #[must_use]
    pub fn host_va(&self) -> HostVa {
        HostVa::from_ptr(self.0.as_ptr().cast::<u8>())
    }
}

/// Pinned 4 KiB read-write RAM page backing authenticated at an audited `unsafe`
/// memory-provider boundary and bound to backing lifetime `'m`.
///
/// Neither `Copy` nor `Clone`, and invariant in `'m`, so safe code cannot copy
/// or shorten a pinned loan past its backing borrow.
#[derive(Debug, PartialEq, Eq)]
pub struct PinnedWritePage<'m>(
    NonNull<[u8; PAGE_SIZE_4K_USIZE]>,
    PhantomData<fn(&'m ()) -> &'m ()>,
);

impl PinnedWritePage<'_> {
    #[must_use]
    pub fn host_va(&self) -> HostVa {
        HostVa::from_ptr(self.0.as_ptr().cast::<u8>())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum InlineRamPageInner<'m> {
    Read(PinnedReadPage<'m>),
    ReadWrite(PinnedWritePage<'m>),
}

/// Permission-typed 4 KiB pinned host RAM page bound to backing lifetime `'m`,
/// returned by a guest-memory provider for direct-mapped inline TLB
/// installation during an active run.
///
/// Safe code cannot fabricate an `InlineRamPage` from a bare `HostVa`: both
/// constructors are `unsafe` and require the provider to prove that the 4 KiB
/// mapping remains live, un-reallocated, and permission-valid for `'m`:
///
/// ```compile_fail,E0133
/// use core::ptr::NonNull;
/// use carrick_softmmu::{InlineRamPage, PAGE_SIZE_4K_USIZE};
///
/// let mut buf = [0u8; PAGE_SIZE_4K_USIZE];
/// let ptr = NonNull::from(&mut buf);
/// let _ = InlineRamPage::from_pinned_read_write(ptr);
/// ```
///
/// `InlineRamPage` is neither `Copy` nor `Clone`, so a loan cannot be silently
/// duplicated across leases or runs:
///
/// ```compile_fail,E0382
/// use carrick_softmmu::InlineRamPage;
///
/// fn dup<'m>(loan: InlineRamPage<'m>) -> (InlineRamPage<'m>, InlineRamPage<'m>) {
///     (loan, loan)
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct InlineRamPage<'m>(InlineRamPageInner<'m>);

impl<'m> InlineRamPage<'m> {
    /// Construct a read-only pinned 4 KiB RAM page loan bound to lifetime `'m`.
    ///
    /// # Safety
    /// `ptr` must point to a readable 4 KiB host RAM page that remains mapped
    /// and un-reallocated for the full lifetime `'m`, with no conflicting host
    /// writes.
    #[must_use]
    pub const unsafe fn from_pinned_read_only(ptr: NonNull<[u8; PAGE_SIZE_4K_USIZE]>) -> Self {
        Self(InlineRamPageInner::Read(PinnedReadPage(ptr, PhantomData)))
    }

    /// Construct a writable pinned 4 KiB RAM page loan bound to lifetime `'m`.
    ///
    /// # Safety
    /// `ptr` must point to a readable and writable 4 KiB host RAM page (not
    /// read-only and not code-tracked) that remains mapped and un-reallocated
    /// for the full lifetime `'m`, with exclusive guest-memory access held by
    /// the caller.
    #[must_use]
    pub const unsafe fn from_pinned_read_write(ptr: NonNull<[u8; PAGE_SIZE_4K_USIZE]>) -> Self {
        Self(InlineRamPageInner::ReadWrite(PinnedWritePage(
            ptr,
            PhantomData,
        )))
    }

    #[must_use]
    pub const fn is_writable(&self) -> bool {
        matches!(self.0, InlineRamPageInner::ReadWrite(_))
    }

    #[must_use]
    pub fn host_va(&self) -> HostVa {
        match &self.0 {
            InlineRamPageInner::Read(page) => page.host_va(),
            InlineRamPageInner::ReadWrite(page) => page.host_va(),
        }
    }

    /// Consume this loan as a read-only pinned page, preserving lifetime `'m`.
    #[must_use]
    pub const fn into_read(self) -> PinnedReadPage<'m> {
        match self.0 {
            InlineRamPageInner::Read(page) => page,
            InlineRamPageInner::ReadWrite(page) => PinnedReadPage(page.0, PhantomData),
        }
    }

    /// Extract a writable pinned page only when this loan was granted with
    /// write permission. Read-only loans always return `None`.
    #[must_use]
    pub const fn into_write(self) -> Option<PinnedWritePage<'m>> {
        match self.0 {
            InlineRamPageInner::Read(_) => None,
            InlineRamPageInner::ReadWrite(page) => Some(page),
        }
    }
}

/// Sealed read-only view of an active [`InlineReadLease`]'s direct-mapped
/// [`SoftTlbPlane`].
///
/// Distinct in type from [`WriteTlbView`]: a read view can never be passed as
/// a write plane:
///
/// ```compile_fail,E0308
/// use carrick_softmmu::{InlineReadTlbStorage, ReadTlbView, WriteTlbView};
///
/// fn takes_write(_: WriteTlbView<'_>) {}
///
/// let mut storage = InlineReadTlbStorage::new();
/// let lease = storage.lease();
/// let read_view: ReadTlbView<'_> = lease.view();
/// takes_write(read_view);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct ReadTlbView<'a>(&'a SoftTlbPlane);

impl<'a> ReadTlbView<'a> {
    #[must_use]
    pub const fn entries_ptr(self) -> *const SoftTlbEntry {
        self.0.entries_ptr()
    }

    #[must_use]
    pub const fn entry(self, index: usize) -> SoftTlbEntry {
        self.0.entry(index)
    }
}

/// Sealed writable view of an active [`InlineWriteLease`]'s direct-mapped
/// [`SoftTlbPlane`].
#[derive(Clone, Copy, Debug)]
pub struct WriteTlbView<'a>(&'a SoftTlbPlane);

impl<'a> WriteTlbView<'a> {
    #[must_use]
    pub const fn entries_ptr(self) -> *const SoftTlbEntry {
        self.0.entries_ptr()
    }

    #[must_use]
    pub const fn entry(self, index: usize) -> SoftTlbEntry {
        self.0.entry(index)
    }
}

struct InlinePlaneStorage {
    plane: Box<SoftTlbPlane>,
    occupied: Vec<u16>,
    occupied_bits: [u64; SOFT_TLB_ENTRIES / 64],
}

impl InlinePlaneStorage {
    fn new() -> Self {
        Self {
            plane: Box::new(SoftTlbPlane::new()),
            occupied: Vec::new(),
            occupied_bits: [0; SOFT_TLB_ENTRIES / 64],
        }
    }

    fn is_empty(&self) -> bool {
        self.occupied.is_empty()
    }

    fn entry(&self, index: usize) -> SoftTlbEntry {
        self.plane.entry(index)
    }

    fn install_raw(&mut self, va_page: GuestVa, host_page: HostVa) -> Option<usize> {
        let index = self.plane.install_page_4k(va_page, host_page)?;
        let word = index >> 6;
        let bit = 1u64 << (index & 63);
        if (self.occupied_bits[word] & bit) == 0 {
            self.occupied_bits[word] |= bit;
            self.occupied.push(index as u16);
        }
        Some(index)
    }

    fn flush(&mut self) -> usize {
        let count = self.occupied.len();
        for idx in self.occupied.drain(..) {
            let index = usize::from(idx);
            self.plane.invalidate_slot(index);
            self.occupied_bits[index >> 6] = 0;
        }
        count
    }
}

/// Pre-allocated backing storage for one direct-mapped inline **read** TLB
/// plane with O(occupied) flushing.
///
/// Entries can only be installed through a lifetime-bound [`InlineReadLease`],
/// which flushes every occupied slot on drop.
pub struct InlineReadTlbStorage(InlinePlaneStorage);

impl InlineReadTlbStorage {
    #[must_use]
    pub fn new() -> Self {
        Self(InlinePlaneStorage::new())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn entry_is_valid(&self, index: usize) -> bool {
        self.0.entry(index).is_valid()
    }

    #[must_use]
    pub(crate) fn entry(&self, index: usize) -> SoftTlbEntry {
        self.0.entry(index)
    }

    pub fn flush(&mut self) -> usize {
        self.0.flush()
    }

    /// Acquire a leak-safe, lifetime-bound RAII read-plane lease tied to
    /// backing lifetime `'backing`.
    ///
    /// Flushes any residual occupied entries before issuing the guard so even a
    /// previously forgotten lease (`core::mem::forget`) can never leak stale
    /// translations to its successor; [`InlineReadLease::drop`] also flushes
    /// unconditionally on normal release.
    pub fn lease<'storage, 'backing>(&'storage mut self) -> InlineReadLease<'storage, 'backing> {
        self.0.flush();
        InlineReadLease {
            storage: self,
            _backing: PhantomData,
        }
    }
}

impl Default for InlineReadTlbStorage {
    fn default() -> Self {
        Self::new()
    }
}

/// Pre-allocated backing storage for one direct-mapped inline **write** TLB
/// plane with O(occupied) flushing.
///
/// Entries can only be installed through a lifetime-bound [`InlineWriteLease`],
/// which accepts only write-permitted pages and flushes every occupied slot on
/// drop. Unleased storage does not expose raw [`SoftTlbEntry`] translations,
/// so even forgetting a lease cannot leak a host address through the storage:
///
/// ```compile_fail,E0599
/// #![forbid(unsafe_code)]
/// use carrick_softmmu::InlineWriteTlbStorage;
/// let storage = InlineWriteTlbStorage::new();
/// let _ = storage.entry(0);
/// ```
pub struct InlineWriteTlbStorage(InlinePlaneStorage);

impl InlineWriteTlbStorage {
    #[must_use]
    pub fn new() -> Self {
        Self(InlinePlaneStorage::new())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn entry_is_valid(&self, index: usize) -> bool {
        self.0.entry(index).is_valid()
    }

    #[must_use]
    pub(crate) fn entry(&self, index: usize) -> SoftTlbEntry {
        self.0.entry(index)
    }

    pub fn flush(&mut self) -> usize {
        self.0.flush()
    }

    /// Acquire a leak-safe, lifetime-bound RAII write-plane lease tied to
    /// exclusive backing lifetime `'backing`.
    ///
    /// Flushes any residual occupied entries before issuing the guard so even a
    /// previously forgotten lease (`core::mem::forget`) can never leak stale
    /// translations to its successor; [`InlineWriteLease::drop`] also flushes
    /// unconditionally on normal release.
    pub fn lease<'storage, 'backing>(&'storage mut self) -> InlineWriteLease<'storage, 'backing> {
        self.0.flush();
        InlineWriteLease {
            storage: self,
            _backing: PhantomData,
        }
    }
}

impl Default for InlineWriteTlbStorage {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII lease over [`InlineReadTlbStorage`] tied to backing lifetime `'backing`.
///
/// Safe page installations borrow the backing for `'backing`, so Rust rejects
/// dropping the backing while the lease (or its [`ReadTlbView`]) is still live:
///
/// ```compile_fail,E0597
/// use carrick_softmmu::{GuestVa, InlineReadPage, InlineReadTlbStorage, PAGE_SIZE_4K_USIZE};
///
/// let mut storage = InlineReadTlbStorage::new();
/// let mut lease = storage.lease();
/// {
///     let page = [0u8; PAGE_SIZE_4K_USIZE];
///     let _ = lease.install_read_page_4k(GuestVa::new(0x1000), InlineReadPage::new(&page));
/// }
/// let _view = lease.view();
/// ```
pub struct InlineReadLease<'storage, 'backing> {
    storage: &'storage mut InlineReadTlbStorage,
    _backing: PhantomData<&'backing [u8]>,
}

impl<'backing> InlineReadLease<'_, 'backing> {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.storage.is_empty()
    }

    #[must_use]
    pub fn entry(&self, index: usize) -> SoftTlbEntry {
        self.storage.entry(index)
    }

    pub fn flush(&mut self) -> usize {
        self.storage.flush()
    }

    #[must_use]
    pub fn view(&self) -> ReadTlbView<'_> {
        ReadTlbView(&self.storage.0.plane)
    }

    /// Install a lifetime-checked read-only page loan into the read plane.
    pub fn install_read_page_4k(
        &mut self,
        va_page: GuestVa,
        page: InlineReadPage<'backing>,
    ) -> Option<usize> {
        self.storage.0.install_raw(va_page, page.host_va())
    }

    /// Install either variant of a lifetime-checked [`InlinePage`] into the
    /// read plane.
    pub fn install_inline_page_4k(
        &mut self,
        va_page: GuestVa,
        page: &InlinePage<'backing>,
    ) -> Option<usize> {
        self.storage
            .0
            .install_raw(va_page, page.as_read().host_va())
    }

    /// Install a pinned [`InlineRamPage`] (read-only or read-write) bound to
    /// `'backing` into the read plane.
    pub fn install_pinned_4k(
        &mut self,
        va_page: GuestVa,
        page: InlineRamPage<'backing>,
    ) -> Option<usize> {
        self.storage
            .0
            .install_raw(va_page, page.into_read().host_va())
    }
}

impl Drop for InlineReadLease<'_, '_> {
    fn drop(&mut self) {
        self.storage.flush();
    }
}

/// RAII lease over [`InlineWriteTlbStorage`] tied to exclusive backing
/// lifetime `'backing`.
///
/// Only write-permitted loans can populate this plane; read-only loans are
/// rejected statically (for [`InlineReadPage`]) or dynamically (returning
/// `None` for [`InlinePage::Read`] and read-only [`InlineRamPage`]). Dropping
/// the lease unconditionally flushes every installed slot.
pub struct InlineWriteLease<'storage, 'backing> {
    storage: &'storage mut InlineWriteTlbStorage,
    _backing: PhantomData<&'backing mut [u8]>,
}

impl<'backing> InlineWriteLease<'_, 'backing> {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.storage.is_empty()
    }

    #[must_use]
    pub fn entry(&self, index: usize) -> SoftTlbEntry {
        self.storage.entry(index)
    }

    pub fn flush(&mut self) -> usize {
        self.storage.flush()
    }

    #[must_use]
    pub fn view(&self) -> WriteTlbView<'_> {
        WriteTlbView(&self.storage.0.plane)
    }

    /// Install a lifetime-checked exclusive writable page loan into the write
    /// plane.
    pub fn install_write_page_4k(
        &mut self,
        va_page: GuestVa,
        page: InlineWritePage<'backing>,
    ) -> Option<usize> {
        self.storage.0.install_raw(va_page, page.host_va())
    }

    /// Install a lifetime-checked [`InlinePage`] into the write plane only if
    /// it is [`InlinePage::ReadWrite`]. Refuses [`InlinePage::Read`] (`None`).
    pub fn install_inline_page_4k(
        &mut self,
        va_page: GuestVa,
        page: InlinePage<'backing>,
    ) -> Option<usize> {
        let writable = page.into_write()?;
        self.storage.0.install_raw(va_page, writable.host_va())
    }

    /// Install a pinned [`InlineRamPage`] bound to `'backing` into the write
    /// plane only if it was granted with write permission. Refuses read-only
    /// loans (`None`).
    pub fn install_pinned_4k(
        &mut self,
        va_page: GuestVa,
        page: InlineRamPage<'backing>,
    ) -> Option<usize> {
        let writable = page.into_write()?;
        self.storage.0.install_raw(va_page, writable.host_va())
    }
}

impl Drop for InlineWriteLease<'_, '_> {
    fn drop(&mut self) {
        self.storage.flush();
    }
}

/// Deterministic structural work counters for [`SoftTlb`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftTlbStats {
    pub hits: u64,
    pub misses: u64,
    pub full_flushes: u64,
    pub va_evictions: u64,
    pub write_evictions: u64,
}

/// Per-CPU software TLB with separate `read`, `write`, and `exec` planes.
/// Not `Clone`: cached translations belong to the one seat serving this TLB.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct SoftTlb {
    pub(crate) read: SoftTlbPlane,
    pub(crate) write: SoftTlbPlane,
    pub(crate) exec: SoftTlbPlane,
    leaf_shifts: [[u8; SOFT_TLB_ENTRIES]; 3],
    large_page_entries: u32,
    stats: SoftTlbStats,
    /// Counts every flush or eviction that can remove an `exec` entry.
    flush_generation: u64,
}

const _: () = {
    assert!(SoftTlbEntry::SIZE == 16);
    assert!(SoftTlbEntry::TAG_OFFSET == 0);
    assert!(SoftTlbEntry::ADDEND_OFFSET == 8);
    assert!(SoftTlbPlane::BYTE_SIZE == 16 * 1024);
};

impl SoftTlb {
    pub const READ_PLANE_OFFSET: usize = 0;
    pub const WRITE_PLANE_OFFSET: usize = SoftTlbPlane::BYTE_SIZE;
    pub const EXEC_PLANE_OFFSET: usize = 2 * SoftTlbPlane::BYTE_SIZE;

    /// Construct an empty [`SoftTlb`] with all entries marked [`TLB_TAG_INVALID`].
    pub const fn new() -> Self {
        Self {
            read: SoftTlbPlane::new(),
            write: SoftTlbPlane::new(),
            exec: SoftTlbPlane::new(),
            leaf_shifts: [[0u8; SOFT_TLB_ENTRIES]; 3],
            large_page_entries: 0,
            stats: SoftTlbStats {
                hits: 0,
                misses: 0,
                full_flushes: 0,
                va_evictions: 0,
                write_evictions: 0,
            },
            flush_generation: 0,
        }
    }
    const fn plane_index(access: Access) -> usize {
        match access {
            Access::Read => 0,
            Access::Write => 1,
            Access::Execute => 2,
        }
    }
    const fn shift_for_leaf_size(leaf_size_bytes: u64) -> u8 {
        if leaf_size_bytes >= (1 << 30) {
            30
        } else if leaf_size_bytes >= (1 << 21) {
            21
        } else {
            12
        }
    }
    const fn plane_by_index(&self, p: usize) -> &SoftTlbPlane {
        match p {
            0 => &self.read,
            1 => &self.write,
            _ => &self.exec,
        }
    }
    const fn plane_by_index_mut(&mut self, p: usize) -> &mut SoftTlbPlane {
        match p {
            0 => &mut self.read,
            1 => &mut self.write,
            _ => &mut self.exec,
        }
    }
    /// Compute the direct-mapped slot index `((va >> 12) & 0x3ff)` for `va`.
    pub const fn index_for(va: GuestVa) -> usize {
        ((va.raw() >> PAGE_SHIFT_4K) as usize) & SOFT_TLB_INDEX_MASK
    }
    /// Encode the low mode bits for `mode`.
    pub const fn mode_tag_bits(mode: CpuAccessMode) -> u64 {
        let mut bits = match mode.cpl {
            Cpl::Ring3 => TLB_TAG_CPL3_BIT,
            Cpl::Ring0 => {
                let mut r0 = 0u64;
                if mode.ac && mode.cr4_smap {
                    r0 |= TLB_TAG_AC_BIT;
                }
                if !mode.cr0_wp {
                    r0 |= TLB_TAG_WP_OFF_BIT;
                }
                if !mode.cr4_smep {
                    r0 |= TLB_TAG_SMEP_OFF_BIT;
                }
                if !mode.cr4_smap {
                    r0 |= TLB_TAG_SMAP_OFF_BIT;
                }
                r0
            }
        };
        if !mode.efer_nxe {
            bits |= TLB_TAG_NXE_OFF_BIT;
        }
        bits
    }
    pub const fn tag_for(va: GuestVa, mode: CpuAccessMode) -> u64 {
        page_base_4k(va) | Self::mode_tag_bits(mode)
    }
    pub const fn addend_for(va: GuestVa, host_page: HostVa) -> u64 {
        (host_page_base_4k(host_page) as u64).wrapping_sub(page_base_4k(va))
    }
    pub const fn read(&self) -> &SoftTlbPlane {
        &self.read
    }
    pub const fn write(&self) -> &SoftTlbPlane {
        &self.write
    }
    pub const fn exec(&self) -> &SoftTlbPlane {
        &self.exec
    }
    pub const fn plane(&self, access: Access) -> &SoftTlbPlane {
        self.plane_by_index(Self::plane_index(access))
    }

    /// Probe the TLB without mutating counters (returns `None` on page crossing or tag miss).
    pub const fn probe_readonly(
        &self,
        va: GuestVa,
        len: usize,
        access: Access,
        mode: CpuAccessMode,
    ) -> Option<usize> {
        if crosses_page_4k(va, len) {
            return None;
        }
        let entry = self.plane(access).entries[Self::index_for(va)];
        if entry.tag == Self::tag_for(va, mode) {
            Some(entry.translate(va))
        } else {
            None
        }
    }

    /// Probe the TLB for an access of `len` bytes at `va`, updating hit/miss counters.
    pub fn probe(
        &mut self,
        va: GuestVa,
        len: usize,
        access: Access,
        mode: CpuAccessMode,
    ) -> Option<usize> {
        if let Some(host_addr) = self.probe_readonly(va, len, access, mode) {
            self.stats.hits += 1;
            Some(host_addr)
        } else {
            self.stats.misses += 1;
            None
        }
    }

    #[allow(dead_code)]
    pub(crate) fn fill_plane(
        &mut self,
        access: Access,
        va: GuestVa,
        mode: CpuAccessMode,
        host_page: HostVa,
    ) -> SoftTlbEntry {
        self.fill_plane_with_leaf_size(access, va, mode, host_page, PAGE_SIZE_4K)
    }

    pub(crate) fn fill_plane_with_leaf_size(
        &mut self,
        access: Access,
        va: GuestVa,
        mode: CpuAccessMode,
        host_page: HostVa,
        leaf_size_bytes: u64,
    ) -> SoftTlbEntry {
        let p = Self::plane_index(access);
        let idx = Self::index_for(va);
        if self.leaf_shifts[p][idx] > 12 {
            self.large_page_entries = self.large_page_entries.saturating_sub(1);
        }
        let new_shift = Self::shift_for_leaf_size(leaf_size_bytes);
        if new_shift > 12 {
            self.large_page_entries = self.large_page_entries.saturating_add(1);
        }
        self.leaf_shifts[p][idx] = new_shift;

        let entry = SoftTlbEntry {
            tag: Self::tag_for(va, mode),
            addend: Self::addend_for(va, host_page),
        };
        self.plane_by_index_mut(p).entries[idx] = entry;
        entry
    }

    /// Flush all entries in `read`, `write`, and `exec` (`mov cr3` semantics).
    pub fn flush_all(&mut self) {
        self.read.flush_all();
        self.write.flush_all();
        self.exec.flush_all();
        self.leaf_shifts = [[0u8; SOFT_TLB_ENTRIES]; 3];
        self.large_page_entries = 0;
        self.stats.full_flushes += 1;
        self.flush_generation = self.flush_generation.wrapping_add(1);
    }

    /// Flush the entire `write` plane across all 1024 entries.
    pub fn flush_write_plane(&mut self) {
        for shift in &mut self.leaf_shifts[1] {
            if *shift > 12 {
                self.large_page_entries = self.large_page_entries.saturating_sub(1);
            }
            *shift = 0;
        }
        self.write.flush_all();
        self.stats.write_evictions += 1;
    }

    fn clear_slot_in_plane(&mut self, p: usize, idx: usize) {
        if self.leaf_shifts[p][idx] > 12 {
            self.large_page_entries = self.large_page_entries.saturating_sub(1);
        }
        self.leaf_shifts[p][idx] = 0;
        self.plane_by_index_mut(p).entries[idx] = SoftTlbEntry::INVALID;
    }

    fn evict_in_plane(&mut self, p: usize, va: GuestVa) -> bool {
        let idx = Self::index_for(va);
        let page_base = va.page_base();
        let mut evicted = false;
        let entry = self.plane_by_index(p).entries[idx];
        if entry.is_valid() && entry.va_page() == page_base {
            self.clear_slot_in_plane(p, idx);
            evicted = true;
        }
        if self.large_page_entries > 0 {
            let target_raw = va.raw();
            for slot in 0..SOFT_TLB_ENTRIES {
                let shift = self.leaf_shifts[p][slot];
                if shift > 12 {
                    let e = self.plane_by_index(p).entries[slot];
                    if e.is_valid() {
                        let mask = !((1u64 << shift) - 1);
                        if (e.va_page() & mask) == (target_raw & mask) {
                            self.clear_slot_in_plane(p, slot);
                            evicted = true;
                        }
                    } else {
                        self.leaf_shifts[p][slot] = 0;
                        self.large_page_entries = self.large_page_entries.saturating_sub(1);
                    }
                }
            }
        }
        evicted
    }

    /// Evict `va` (and any sibling slots of a 2 MiB / 1 GiB leaf covering `va`) across all planes (`invlpg`).
    pub fn evict_va(&mut self, va: GuestVa) {
        for p in 0..3 {
            let _ = self.evict_in_plane(p, va);
        }
        self.stats.va_evictions += 1;
        self.flush_generation = self.flush_generation.wrapping_add(1);
    }

    /// Evict every 4 KiB or large-page entry overlapping `[start_va, start_va + len_bytes)`.
    pub fn evict_range(&mut self, start_va: GuestVa, len_bytes: u64) {
        if len_bytes == 0 {
            self.evict_va(start_va);
            return;
        }
        let first_page = start_va.page_base();
        let last_page =
            start_va.raw().saturating_add(len_bytes.saturating_sub(1)) & PAGE_BASE_MASK_4K;
        let page_count =
            ((last_page.saturating_sub(first_page)) >> PAGE_SHIFT_4K).saturating_add(1);
        if page_count > (SOFT_TLB_ENTRIES as u64) {
            self.flush_all();
            return;
        }
        let mut page = first_page;
        loop {
            self.evict_va(GuestVa::new(page));
            if page == last_page {
                break;
            }
            let Some(next) = page.checked_add(PAGE_SIZE_4K) else {
                break;
            };
            page = next;
        }
    }

    /// Evict `va`'s 4 KiB page (and any large-page sibling covering `va`) from the `write` plane only.
    pub fn evict_write_va(&mut self, va: GuestVa) -> bool {
        let evicted = self.evict_in_plane(1, va);
        self.stats.write_evictions += 1;
        evicted
    }

    /// Moves whenever a flush or an eviction may have removed an `exec`
    /// translation ([`Self::flush_all`], [`Self::evict_va`],
    /// [`Self::evict_range`]); unlike [`Self::stats`] it is never reset. An
    /// engine that follows block links without re-probing the `exec` plane
    /// drops those links when this moves (#3863).
    #[must_use]
    pub const fn flush_generation(&self) -> u64 {
        self.flush_generation
    }

    /// Snapshot deterministic structural counters.
    pub const fn stats(&self) -> SoftTlbStats {
        self.stats
    }

    /// Reset structural counters to zero without altering cached entries.
    pub fn reset_stats(&mut self) {
        self.stats = SoftTlbStats::default();
    }
}

impl Default for SoftTlb {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod layout_pin_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// Mode bits of `SoftTlb::mode_tag_bits`, indexed by
    /// `cpl3 | ac << 1 | cr0_wp << 2 | cr4_smep << 3 | cr4_smap << 4 | efer_nxe << 5`.
    /// Recorded from main before the stage-1 vocabulary extraction (#2480);
    /// an extraction that changes any of them changes the cache identity.
    const X86_MODE_TAG_BITS: [u64; 64] = [
        0x3c, 0x21, 0x3c, 0x21, 0x38, 0x21, 0x38, 0x21, 0x34, 0x21, 0x34, 0x21, 0x30, 0x21, 0x30,
        0x21, 0x2c, 0x21, 0x2e, 0x21, 0x28, 0x21, 0x2a, 0x21, 0x24, 0x21, 0x26, 0x21, 0x20, 0x21,
        0x22, 0x21, 0x1c, 0x01, 0x1c, 0x01, 0x18, 0x01, 0x18, 0x01, 0x14, 0x01, 0x14, 0x01, 0x10,
        0x01, 0x10, 0x01, 0x0c, 0x01, 0x0e, 0x01, 0x08, 0x01, 0x0a, 0x01, 0x04, 0x01, 0x06, 0x01,
        0x00, 0x01, 0x02, 0x01,
    ];

    fn mode(index: u32, stack_access: bool) -> CpuAccessMode {
        let bit = |n: u32| index & (1 << n) != 0;
        let base = if bit(0) {
            CpuAccessMode::ring3_with_ac(bit(1))
        } else {
            CpuAccessMode::ring0(bit(1))
        };
        base.with_cr0_wp(bit(2))
            .with_cr4_smep(bit(3))
            .with_cr4_smap(bit(4))
            .with_efer_nxe(bit(5))
            .with_stack_access(stack_access)
    }

    #[test]
    fn soft_tlb_entry_layout_and_tag_constants_are_pinned() {
        assert_eq!(SoftTlbEntry::SIZE, 16);
        assert_eq!(core::mem::align_of::<SoftTlbEntry>(), 16);
        assert_eq!(SoftTlbEntry::TAG_OFFSET, 0);
        assert_eq!(SoftTlbEntry::ADDEND_OFFSET, 8);
        assert_eq!(
            core::mem::offset_of!(SoftTlbEntry, tag),
            SoftTlbEntry::TAG_OFFSET
        );
        assert_eq!(
            core::mem::offset_of!(SoftTlbEntry, addend),
            SoftTlbEntry::ADDEND_OFFSET
        );
        assert_eq!(SoftTlbPlane::BYTE_SIZE, 16 * 1024);
        assert_eq!(SoftTlb::WRITE_PLANE_OFFSET, 16 * 1024);
        assert_eq!(SoftTlb::EXEC_PLANE_OFFSET, 32 * 1024);
        assert_eq!(
            (SOFT_TLB_BITS, SOFT_TLB_ENTRIES, SOFT_TLB_INDEX_MASK),
            (10, 1024, 0x3ff)
        );
        assert_eq!(TLB_TAG_INVALID, u64::MAX);
        assert_eq!(
            [
                TLB_TAG_CPL3_BIT,
                TLB_TAG_AC_BIT,
                TLB_TAG_WP_OFF_BIT,
                TLB_TAG_SMEP_OFF_BIT,
                TLB_TAG_SMAP_OFF_BIT,
                TLB_TAG_NXE_OFF_BIT,
                TLB_TAG_MODE_MASK,
            ],
            [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x3f]
        );
    }

    #[test]
    fn x86_mode_matrix_tags_are_byte_identical() {
        let vas = [
            0,
            0x0000_0000_0040_1234,
            0x0000_7fff_ffff_ffff,
            0xffff_8000_0000_0abc,
            0xffff_ffff_ffff_f000,
        ];
        for (index, &expected) in X86_MODE_TAG_BITS.iter().enumerate() {
            for stack_access in [false, true] {
                let mode = mode(index as u32, stack_access);
                assert_eq!(SoftTlb::mode_tag_bits(mode), expected, "mode {index}");
                for raw in vas {
                    let va = GuestVa::new(raw);
                    let tag = SoftTlb::tag_for(va, mode);
                    assert_eq!(tag, (raw & !0xfff) | expected, "mode {index} va {raw:#x}");
                    assert_ne!(tag, TLB_TAG_INVALID, "mode {index} va {raw:#x}");
                }
            }
        }
    }

    #[test]
    fn softmmu_access_is_the_neutral_leaf_access() {
        let access: carrick_mmu_core::stage1::LeafAccess = crate::Access::Write;
        assert_eq!(
            core::any::TypeId::of::<crate::Access>(),
            core::any::TypeId::of::<carrick_mmu_core::stage1::LeafAccess>()
        );
        assert_eq!(access, carrick_mmu_core::stage1::LeafAccess::Write);
    }

    #[test]
    fn access_planes_map_read_write_execute_to_zero_one_two() {
        let tlb = SoftTlb::new();
        let base = core::ptr::from_ref(&tlb) as usize;
        let planes = [
            (Access::Read, SoftTlb::READ_PLANE_OFFSET),
            (Access::Write, SoftTlb::WRITE_PLANE_OFFSET),
            (Access::Execute, SoftTlb::EXEC_PLANE_OFFSET),
        ];
        for (access, offset) in planes {
            let plane = core::ptr::from_ref(tlb.plane(access)) as usize;
            assert_eq!(plane - base, offset, "{access:?}");
        }
    }

    #[test]
    fn plane_install_page_4k_translates_extreme_vas_and_refuses_bad_inputs() {
        use crate::domains::AuthenticatedGpa;
        use crate::placement::{LinearPlacement, MmioHoles};
        // SAFETY: only address arithmetic is tested below; nothing is dereferenced.
        let placement = unsafe {
            LinearPlacement::new(0x0000_7f00_0001_0000usize, 0x30_000, MmioHoles::empty())
        }
        .expect("linear placement");
        let host_at = |offset: u64| {
            placement
                .host(AuthenticatedGpa::from_authenticated_raw(offset))
                .expect("placed host page")
        };
        let mut plane = SoftTlbPlane::new();
        // Negative witnesses: unaligned guest VA or null host page must be refused.
        assert_eq!(
            plane.install_page_4k(GuestVa::new(0x1001), host_at(0)),
            None
        );
        assert_eq!(
            plane.install_page_4k(
                GuestVa::new(0x1000),
                HostVa::from_ptr(core::ptr::null::<u8>())
            ),
            None
        );
        assert!(
            !plane
                .entry(SoftTlb::index_for(GuestVa::new(0x1000)))
                .is_valid()
        );

        // Extreme VAs: page 0 and highest canonical 64-bit page 0xffff_ffff_ffff_f000.
        for (va_page, host_off, off) in [
            (0x0000_0000_0000_0000u64, 0x0000u64, 0x234u64),
            (0xffff_ffff_ffff_f000u64, 0x10000u64, 0xff8u64),
            (0x0000_0060_0017_4000u64, 0x20000u64, 0x080u64),
        ] {
            let host_page = host_at(host_off);
            let idx = plane
                .install_page_4k(GuestVa::new(va_page), host_page)
                .expect("aligned page must install");
            let entry = plane.entry(idx);
            assert!(entry.is_valid());
            assert_eq!(entry.tag, va_page);
            assert_eq!(entry.tag & 1, 0, "valid tag must keep bit 0 clear");
            assert_eq!(
                entry.translate(GuestVa::new(va_page | off)),
                host_page.raw() + off as usize
            );
            plane.invalidate_slot(idx);
            assert_eq!(plane.entry(idx), SoftTlbEntry::INVALID);
            assert_eq!(SoftTlbEntry::INVALID.tag & 1, 1);
        }
    }

    #[test]
    fn inline_leases_enforce_read_write_separation_and_flush_on_drop() {
        let ro_page = [0x11u8; PAGE_SIZE_4K_USIZE];
        let mut rw_page = [0x22u8; PAGE_SIZE_4K_USIZE];
        let ro_va = GuestVa::new(0x10000);
        let rw_va = GuestVa::new(0x20000);

        let mut read_storage = InlineReadTlbStorage::new();
        let mut write_storage = InlineWriteTlbStorage::new();

        {
            let mut read_lease = read_storage.lease();
            let mut write_lease = write_storage.lease();

            // Safe borrowed read page installs into read plane, never write plane.
            let ro_idx = read_lease
                .install_read_page_4k(ro_va, InlineReadPage::new(&ro_page))
                .expect("read install");
            assert!(read_lease.view().entry(ro_idx).is_valid());
            assert_eq!(
                write_lease.install_inline_page_4k(ro_va, InlinePage::read(&ro_page)),
                None,
                "InlineWriteLease must refuse InlinePage::Read"
            );
            assert!(write_lease.is_empty());

            // Pinned read-only loan is also refused by write lease.
            // SAFETY: `ro_page` outlives this block and lease.
            let pinned_ro =
                unsafe { InlineRamPage::from_pinned_read_only(NonNull::from(&ro_page)) };
            assert!(!pinned_ro.is_writable());
            assert_eq!(
                pinned_ro.into_write(),
                None,
                "read-only InlineRamPage::into_write must return None"
            );
            // SAFETY: `ro_page` outlives this block and lease.
            let pinned_ro_for_lease =
                unsafe { InlineRamPage::from_pinned_read_only(NonNull::from(&ro_page)) };
            assert_eq!(
                write_lease.install_pinned_4k(ro_va, pinned_ro_for_lease),
                None,
                "InlineWriteLease must refuse read-only InlineRamPage"
            );
            assert!(write_lease.is_empty());

            // Exclusive write page installs into write plane.
            let rw_idx = write_lease
                .install_inline_page_4k(rw_va, InlinePage::read_write(&mut rw_page))
                .expect("write install");
            assert!(write_lease.view().entry(rw_idx).is_valid());
            assert!(!read_lease.is_empty());
            assert!(!write_lease.is_empty());
        }

        // Both leases dropped while populated -> both backing storages are flushed!
        assert!(
            read_storage.is_empty(),
            "InlineReadLease::drop must flush populated read plane"
        );
        assert!(
            !read_storage.entry_is_valid(SoftTlb::index_for(ro_va)),
            "InlineReadLease::drop must invalidate read plane slot"
        );
        assert!(
            write_storage.is_empty(),
            "InlineWriteLease::drop must flush populated write plane"
        );
        assert!(
            !write_storage.entry_is_valid(SoftTlb::index_for(rw_va)),
            "InlineWriteLease::drop must invalidate write plane slot"
        );
    }

    /// Leak-safety witness (#4098 Astra P0-2): forgetting a populated
    /// `InlineReadLease` or `InlineWriteLease` (`core::mem::forget`) skips
    /// `Drop`, so re-acquiring a fresh lease from the same storage must clear
    /// all residual entries before returning.
    #[test]
    fn forgotten_inline_read_and_write_leases_clear_stale_entries_on_reacquire() {
        let va = GuestVa::new(0x4000);

        let mut read_storage = InlineReadTlbStorage::new();
        let read_index = {
            let buf = alloc::boxed::Box::new([0x11u8; PAGE_SIZE_4K_USIZE]);
            let mut lease = read_storage.lease();
            let i = lease
                .install_read_page_4k(va, InlineReadPage::new(&buf))
                .expect("install read page");
            assert!(lease.view().entry(i).is_valid());
            core::mem::forget(lease);
            i
        };
        let fresh_read = read_storage.lease();
        assert!(
            fresh_read.is_empty(),
            "re-acquiring InlineReadLease after mem::forget must clear occupied list"
        );
        assert_eq!(
            fresh_read.view().entry(read_index),
            SoftTlbEntry::INVALID,
            "re-acquiring InlineReadLease after mem::forget must invalidate stale entry"
        );
        drop(fresh_read);

        let mut write_storage = InlineWriteTlbStorage::new();
        let write_index = {
            let mut buf = alloc::boxed::Box::new([0x22u8; PAGE_SIZE_4K_USIZE]);
            let mut lease = write_storage.lease();
            let i = lease
                .install_write_page_4k(va, InlineWritePage::new(&mut buf))
                .expect("install write page");
            assert!(lease.view().entry(i).is_valid());
            core::mem::forget(lease);
            i
        };
        let fresh_write = write_storage.lease();
        assert!(
            fresh_write.is_empty(),
            "re-acquiring InlineWriteLease after mem::forget must clear occupied list"
        );
        assert_eq!(
            fresh_write.view().entry(write_index),
            SoftTlbEntry::INVALID,
            "re-acquiring InlineWriteLease after mem::forget must invalidate stale entry"
        );
    }
}
