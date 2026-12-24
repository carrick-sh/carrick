//! Per-CPU L1 software TLB (`read`, `write`, `exec` planes).
//!
//! Each plane holds `1024` 16-byte [`SoftTlbEntry`] records. In a [`SoftTlb`], a page has the one place
//! `(va >> 12) & 0x3ff`. Among the pages that are lent to translated code on arm64, it has two.

use alloc::boxed::Box;
use alloc::vec::Vec;
use carrick_wire::wrong;
use core::marker::PhantomData;
use core::mem::size_of;
use core::ptr::NonNull;

use crate::domains::HostVa;
use crate::domains::{
    Access, Cpl, CpuAccessMode, GuestVa, PAGE_BASE_MASK_4K, PAGE_SHIFT_4K, PAGE_SIZE_4K, X86Page4K,
    crosses_page_4k, page_base_4k,
};
use crate::placement::host_page_base_4k;

pub const PAGE_SIZE_4K_USIZE: usize = PAGE_SIZE_4K as usize;

pub const SOFT_TLB_BITS: u32 = 10;
pub const SOFT_TLB_ENTRIES: usize = 1 << SOFT_TLB_BITS;
pub const SOFT_TLB_INDEX_MASK: usize = SOFT_TLB_ENTRIES - 1;
/// A page that is lent to translated code has two places in its [`SoftTlbPlane`], and so has every page with the same
/// [`LOAN_SET_BITS`] in its number. With one place each, two pages that a loop reads by turns would throw each other out
/// every time.
pub const LOAN_SET_BITS: u32 = SOFT_TLB_BITS - 1;
/// From a page's first place to its second, in entries.
const LOAN_SETS: usize = 1 << LOAN_SET_BITS;
/// The same in bytes.
pub const LOAN_SECOND_PLACE: usize = LOAN_SETS * SoftTlbEntry::SIZE;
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
/// Bit position of the 6-bit multi-regime PCID tag inside [`SoftTlbEntry::tag`]
/// (`bits [11:6]`, leaving bits `[63:12]` for `va_page` and bits `[5:0]` for
/// [`TLB_TAG_MODE_MASK`], #4038).
pub const TLB_TAG_REGIME_SHIFT: u32 = 6;
/// Mask of the 6-bit multi-regime tag inside [`SoftTlbEntry::tag`].
pub const TLB_TAG_REGIME_MASK: u64 = 0x3f << TLB_TAG_REGIME_SHIFT;
/// Maximum valid regime tag (`62`, never `63`), guaranteeing a valid tag can
/// never equal [`TLB_TAG_INVALID`] (`u64::MAX`) for any `(va, mode)`.
pub const TLB_MAX_REGIME_TAG: u8 = 62;
/// Number of concurrently pooled regimes (PCIDs) in [`SoftTlb`] (#4038).
pub const SOFT_TLB_REGIME_SLOTS: usize = 4;
/// Maximum narrow `INVLPG` page evictions queued on [`SoftTlb`] between chain
/// reconciliations before failing closed to a full `global_flush_generation`
/// bump (#4036).
pub const SOFT_TLB_PENDING_VA_CAP: usize = 16;

const LEAF_SHIFT_MASK: u8 = 0x7f;
const LEAF_GLOBAL_BIT: u8 = 0x80;

/// Virtual-address comparison width for narrow TLB and executable-page
/// invalidations (#4036).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaMatch {
    /// Full 64-bit canonical virtual address comparison (x86-64 `INVLPG`).
    Full64,
    /// Low 56-bit virtual address comparison ignoring bits `[63:56]`
    /// (AArch64 `TLBI VA*`, which carries `VA[55:12]` and must match both
    /// TTBR0/TTBR1 sign-extended VAs and TBI-tagged guest pointers).
    Low56,
}

impl VaMatch {
    /// Whether `entry_va` (mapped with `leaf_shift` in `{12, 21, 30}`) covers
    /// `target_va` under this address-matching rule.
    #[must_use]
    pub const fn covers(self, entry_va: u64, target_va: u64, leaf_shift: u8) -> bool {
        let shift = if leaf_shift < 12 || leaf_shift > 30 {
            12
        } else {
            leaf_shift
        };
        let span_mask = !((1u64 << shift) - 1);
        let mask = match self {
            Self::Full64 => span_mask,
            Self::Low56 => span_mask & 0x00ff_ffff_ffff_ffff,
        };
        (entry_va & mask) == (target_va & mask)
    }
}

/// Key identifying one pooled translation regime inside [`SoftTlb`] (#4038).
///
/// On x86-64 this is `(cr3_root_gpa, pcid)`. When `CR4.PCIDE == 0`, `pcid` is
/// always `0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SoftTlbRegimeKey {
    pub root_gpa: u64,
    pub pcid: u16,
}

/// Outcome returned by [`SoftTlb::select_regime`] so the caller's chain-state
/// pool stays synchronized with any PCID flush or LRU eviction (#4038).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftTlbRegimeOutcome {
    /// Active regime tag now installed in [`SoftTlb`] (`0..=62`).
    pub tag: u8,
    /// Whether an existing pooled slot for the exact `key` was reused with
    /// zero TLB invalidation.
    pub hit: bool,
    /// Previously pooled regime evicted by LRU or replaced on a `root_gpa`
    /// change for the same PCID (its chain slot, if any, must be invalidated).
    pub evicted_regime: Option<SoftTlbRegimeKey>,
    /// Whether the target regime itself was flushed (`no_flush == false` or
    /// `root_gpa` changed for the same PCID).
    pub flushed_target: bool,
}

/// Narrow `INVLPG` page evictions drained from [`SoftTlb`] by the soft CPU
/// before reconciling executable chain links (#4036).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingVaEvictions {
    pages: [GuestVa; SOFT_TLB_PENDING_VA_CAP],
    len: usize,
    overflowed: bool,
}

impl PendingVaEvictions {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && !self.overflowed
    }

    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    #[must_use]
    pub fn pages(&self) -> &[GuestVa] {
        &self.pages[..self.len]
    }
}

/// Single 16-byte software TLB entry.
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
    /// Extract the 6-bit multi-regime tag (`bits [11:6]`) from a valid entry.
    pub const fn regime_tag(self) -> u8 {
        ((self.tag & TLB_TAG_REGIME_MASK) >> TLB_TAG_REGIME_SHIFT) as u8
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

/// One 1024-entry TLB plane (`16 KiB`).
///
/// Entries cannot be installed directly from outside `carrick-soft` with a
/// raw `HostVa`; inline soft-CPU planes must be populated through the
/// permission-typed, lifetime-bound [`InlineReadLease`] and
/// [`InlineWriteLease`] interfaces:
///
/// ```compile_fail,E0624
/// use carrick_soft::{GuestVa, HostVa, SoftTlbPlane};
///
/// let mut plane = SoftTlbPlane::new();
/// let _ = plane.install_page_4k(1, GuestVa::new(0x1000), HostVa::new(0x2000));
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
    /// table, shared by x86 and AArch64 inline JIT probes.
    pub const fn entries_ptr(&self) -> *const SoftTlbEntry {
        self.entries.as_ptr()
    }
    /// Install a 4 KiB page translation (`tag = va_page`,
    /// `addend = host_page - va_page`) at `index`.
    ///
    /// Crate-private: external callers populate planes only through
    /// permission-typed [`InlineReadLease`] / [`InlineWriteLease`] handles.
    /// Refuses unaligned `va_page` or a null `host_page` without mutating the
    /// plane, preserving the invariant that every valid entry has bit 0 of
    /// `tag` clear (distinct from [`TLB_TAG_INVALID`]).
    pub(crate) fn install_page_4k(
        &mut self,
        index: usize,
        va_page: GuestVa,
        host_page: HostVa,
    ) -> Option<()> {
        if (va_page.raw() & crate::domains::PAGE_OFFSET_MASK_4K) != 0 || host_page.raw() == 0 {
            return None;
        }
        self.entries[index] = SoftTlbEntry {
            tag: va_page.raw(),
            addend: (host_page.raw() as u64).wrapping_sub(va_page.raw()),
        };
        Some(())
    }
    /// The places of a page that is lent, the first one first.
    const fn loan_places(va: GuestVa) -> [usize; 2] {
        let first = SoftTlb::index_for(va) % LOAN_SETS;
        [first, first | LOAN_SETS]
    }
    /// What translated code finds for this address, or [`SoftTlbEntry::INVALID`].
    fn loan(&self, va: GuestVa) -> SoftTlbEntry {
        if wrong!(LoansAreSoughtInOnePlace) {
            return self.entries[SoftTlb::index_for(va)];
        }
        let found = Self::loan_places(va).map(|place| self.entries[place]);
        let of_page =
            |entry: &SoftTlbEntry| entry.is_valid() && entry.va_page() == page_base_4k(va);
        found.into_iter().find(of_page).unwrap_or_default()
    }
    /// Invalidate a single slot (no-op if out of range).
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
/// use carrick_soft::{GuestVa, InlineReadPage, InlineWriteTlbStorage, PAGE_SIZE_4K_USIZE};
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
        HostVa::new(self.0.as_ptr() as usize)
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
        HostVa::new(self.0.as_ptr() as usize)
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
        HostVa::new(self.0.as_ptr() as usize)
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
        HostVa::new(self.0.as_ptr() as usize)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum InlineRamPageInner<'m> {
    Read(PinnedReadPage<'m>),
    ReadWrite(PinnedWritePage<'m>),
}

/// Permission-typed 4 KiB pinned host RAM page bound to backing lifetime `'m`,
/// returned by a guest-memory provider for inline TLB
/// installation during an active run.
///
/// Safe code cannot fabricate an `InlineRamPage` from a bare `HostVa`: both
/// constructors are `unsafe` and require the provider to prove that the 4 KiB
/// mapping remains live, un-reallocated, and permission-valid for `'m`:
///
/// ```compile_fail,E0133
/// use core::ptr::NonNull;
/// use carrick_soft::{InlineRamPage, PAGE_SIZE_4K_USIZE};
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
/// use carrick_soft::InlineRamPage;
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

/// Sealed read-only view of an active [`InlineReadLease`]'s
/// [`SoftTlbPlane`].
///
/// Distinct in type from [`WriteTlbView`]: a read view can never be passed as
/// a write plane:
///
/// ```compile_fail,E0308
/// use carrick_soft::{InlineReadTlbStorage, ReadTlbView, WriteTlbView};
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

    /// What translated code finds for this address, or [`SoftTlbEntry::INVALID`].
    #[must_use]
    pub fn loan(self, va: GuestVa) -> SoftTlbEntry {
        self.0.loan(va)
    }
}

/// Sealed writable view of an active [`InlineWriteLease`]'s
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

    /// What translated code finds for this address, or [`SoftTlbEntry::INVALID`].
    #[must_use]
    pub fn loan(self, va: GuestVa) -> SoftTlbEntry {
        self.0.loan(va)
    }
}

struct InlinePlaneStorage {
    plane: Box<SoftTlbPlane>,
    occupied: Vec<u16>,
    occupied_bits: [u64; SOFT_TLB_ENTRIES / 64],
    leaf_shifts: Box<[u8; SOFT_TLB_ENTRIES]>,
    large_page_entries: u32,
}

impl InlinePlaneStorage {
    fn new() -> Self {
        Self {
            plane: Box::new(SoftTlbPlane::new()),
            occupied: Vec::new(),
            occupied_bits: [0; SOFT_TLB_ENTRIES / 64],
            leaf_shifts: Box::new([0u8; SOFT_TLB_ENTRIES]),
            large_page_entries: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.occupied.is_empty()
    }

    fn entry(&self, index: usize) -> SoftTlbEntry {
        self.plane.entry(index)
    }

    fn install_raw(&mut self, va_page: GuestVa, host_page: HostVa) -> Option<usize> {
        self.install_raw_with_shift(va_page, host_page, 12)
    }

    fn install_raw_with_shift(
        &mut self,
        va_page: GuestVa,
        host_page: HostVa,
        leaf_shift: u8,
    ) -> Option<usize> {
        if !matches!(leaf_shift, 12 | 21 | 30) {
            return None;
        }
        let [first, second] = SoftTlbPlane::loan_places(va_page);
        let (thrown_out, its_shift) = (self.plane.entry(first), self.leaf_shifts[first]);
        self.plane.install_page_4k(first, va_page, host_page)?;
        self.occupy(first, leaf_shift);
        if thrown_out.is_valid()
            && thrown_out.va_page() != va_page.raw()
            && !wrong!(LoansHaveOnePlace)
        {
            self.plane.entries[second] = thrown_out;
            let its_shift = if wrong!(MovedLoansAreSmall) {
                12
            } else {
                its_shift
            };
            self.occupy(second, its_shift);
        } else if self.plane.entry(second).tag == va_page.raw() {
            // An older loan of the same page. Its first place was free again.
            self.clear_occupied_index(second);
        }
        Some(first)
    }

    /// Keeps the books for an entry that has just come to `index`.
    fn occupy(&mut self, index: usize, leaf_shift: u8) {
        if self.leaf_shifts[index] > 12 {
            self.large_page_entries = self.large_page_entries.saturating_sub(1);
        }
        if leaf_shift > 12 {
            self.large_page_entries = self.large_page_entries.saturating_add(1);
        }
        self.leaf_shifts[index] = leaf_shift;
        let word = index >> 6;
        let bit = 1u64 << (index & 63);
        if (self.occupied_bits[word] & bit) == 0 {
            self.occupied_bits[word] |= bit;
            self.occupied.push(index as u16);
        }
    }

    fn clear_occupied_index(&mut self, index: usize) {
        if self.leaf_shifts[index] > 12 {
            self.large_page_entries = self.large_page_entries.saturating_sub(1);
        }
        self.leaf_shifts[index] = 0;
        self.plane.invalidate_slot(index);
        let word = index >> 6;
        let bit = 1u64 << (index & 63);
        if (self.occupied_bits[word] & bit) != 0 {
            self.occupied_bits[word] &= !bit;
            if let Some(pos) = self
                .occupied
                .iter()
                .position(|&slot| usize::from(slot) == index)
            {
                self.occupied.swap_remove(pos);
            }
        }
    }

    /// Narrowly evict `va` (and any cached 4 KiB subpage belonging to a 2 MiB
    /// or 1 GiB leaf covering `va`), leaving all unrelated slots intact (#4036).
    fn evict_va(&mut self, va: GuestVa, match_kind: VaMatch) -> usize {
        let mut evicted = 0usize;
        for (nth, place) in SoftTlbPlane::loan_places(va).into_iter().enumerate() {
            let entry = self.plane.entry(place);
            if entry.is_valid()
                && match_kind.covers(entry.va_page(), va.raw(), 12)
                && !(nth > 0 && wrong!(PageFlushLeavesSecondLoan))
            {
                self.clear_occupied_index(place);
                evicted += 1;
            }
        }
        if self.large_page_entries > 0 {
            let mut i = 0;
            while i < self.occupied.len() {
                let slot = usize::from(self.occupied[i]);
                let shift = self.leaf_shifts[slot];
                if shift > 12 {
                    let entry = self.plane.entry(slot);
                    if !entry.is_valid() || match_kind.covers(entry.va_page(), va.raw(), shift) {
                        self.clear_occupied_index(slot);
                        if entry.is_valid() {
                            evicted += 1;
                        }
                        continue;
                    }
                }
                i += 1;
            }
        }
        evicted
    }

    fn flush(&mut self) -> usize {
        let count = self.occupied.len();
        for idx in self.occupied.drain(..) {
            let index = usize::from(idx);
            if index >= LOAN_SETS && wrong!(FlushLeavesSecondLoans) {
                continue;
            }
            self.plane.invalidate_slot(index);
            self.leaf_shifts[index] = 0;
            self.occupied_bits[index >> 6] = 0;
        }
        self.large_page_entries = 0;
        count
    }
}

/// Pre-allocated backing storage for one inline **read** TLB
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
    pub(crate) fn entry(&self, index: usize) -> SoftTlbEntry {
        self.0.entry(index)
    }

    /// Whether translated code finds a page for this address.
    #[must_use]
    pub fn lends(&self, va: GuestVa) -> bool {
        self.0.plane.loan(va).is_valid()
    }

    pub fn flush(&mut self) -> usize {
        self.0.flush()
    }

    pub fn evict_va(&mut self, va: GuestVa, match_kind: VaMatch) -> usize {
        self.0.evict_va(va, match_kind)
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

/// Pre-allocated backing storage for one inline **write** TLB
/// plane with O(occupied) flushing.
///
/// Entries can only be installed through a lifetime-bound [`InlineWriteLease`],
/// which accepts only write-permitted pages and flushes every occupied slot on
/// drop. Unleased storage does not expose raw [`SoftTlbEntry`] translations,
/// so even forgetting a lease cannot leak a host address through the storage:
///
/// ```compile_fail,E0624
/// #![forbid(unsafe_code)]
/// use carrick_soft::InlineWriteTlbStorage;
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
    pub(crate) fn entry(&self, index: usize) -> SoftTlbEntry {
        self.0.entry(index)
    }

    /// Whether translated code finds a page for this address.
    #[must_use]
    pub fn lends(&self, va: GuestVa) -> bool {
        self.0.plane.loan(va).is_valid()
    }

    pub fn flush(&mut self) -> usize {
        self.0.flush()
    }

    pub fn evict_va(&mut self, va: GuestVa, match_kind: VaMatch) -> usize {
        self.0.evict_va(va, match_kind)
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
/// use carrick_soft::{GuestVa, InlineReadPage, InlineReadTlbStorage, PAGE_SIZE_4K_USIZE};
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

    /// Whether translated code finds a page for this address.
    #[must_use]
    pub fn lends(&self, va: GuestVa) -> bool {
        self.storage.lends(va)
    }

    pub fn flush(&mut self) -> usize {
        self.storage.flush()
    }

    /// Narrowly evict `va` (and any cached large-page sibling covering `va`)
    /// from this inline plane, preserving all unrelated entries (#4036).
    pub fn evict_va(&mut self, va: GuestVa, match_kind: VaMatch) -> usize {
        self.storage.evict_va(va, match_kind)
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

    /// Install a pinned [`InlineRamPage`] with its stage-1 leaf shift
    /// (`12`, `21`, or `30`) so narrow [`Self::evict_va`] evicts every cached
    /// subpage of a large leaf (#4036). Refuses invalid shifts without
    /// mutating the plane.
    pub fn install_pinned_with_leaf_shift(
        &mut self,
        va_page: GuestVa,
        page: InlineRamPage<'backing>,
        leaf_shift: u8,
    ) -> Option<usize> {
        self.storage
            .0
            .install_raw_with_shift(va_page, page.into_read().host_va(), leaf_shift)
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

    /// Whether translated code finds a page for this address.
    #[must_use]
    pub fn lends(&self, va: GuestVa) -> bool {
        self.storage.lends(va)
    }

    pub fn flush(&mut self) -> usize {
        self.storage.flush()
    }

    /// Narrowly evict `va` (and any cached large-page sibling covering `va`)
    /// from this inline plane, preserving all unrelated entries (#4036).
    pub fn evict_va(&mut self, va: GuestVa, match_kind: VaMatch) -> usize {
        self.storage.evict_va(va, match_kind)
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

    /// Install a pinned writable [`InlineRamPage`] with its stage-1 leaf shift
    /// (`12`, `21`, or `30`) so narrow [`Self::evict_va`] evicts every cached
    /// subpage of a large leaf (#4036). Refuses read-only loans or invalid
    /// shifts without mutating the plane.
    pub fn install_pinned_with_leaf_shift(
        &mut self,
        va_page: GuestVa,
        page: InlineRamPage<'backing>,
        leaf_shift: u8,
    ) -> Option<usize> {
        let writable = page.into_write()?;
        self.storage
            .0
            .install_raw_with_shift(va_page, writable.host_va(), leaf_shift)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SoftTlbRegimeSlot {
    key: SoftTlbRegimeKey,
    tag: u8,
    last_used: u64,
}

/// Per-CPU software TLB with separate `read`, `write`, and `exec` planes.
/// Not `Clone`: cached translations belong to the one seat serving this TLB.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct SoftTlb {
    pub(crate) read: SoftTlbPlane,
    pub(crate) write: SoftTlbPlane,
    pub(crate) exec: SoftTlbPlane,
    /// Low 7 bits: leaf shift (`0`, `12`, `21`, `30`). Bit 7: x86 `G` (global).
    leaf_shifts: [[u8; SOFT_TLB_ENTRIES]; 3],
    large_page_entries: u32,
    stats: SoftTlbStats,
    /// Counts every flush or eviction that can remove an `exec` entry
    /// (including narrow `evict_va` and single-PCID flushes).
    flush_generation: u64,
    /// Counts only full / global flushes (and pending-VA overflow) that
    /// invalidate every pooled regime's executable links (#4036, #4038).
    global_flush_generation: u64,
    active_regime_tag: u8,
    next_regime_tag: u8,
    active_regime: Option<SoftTlbRegimeKey>,
    regime_lru_clock: u64,
    regime_slots: [Option<SoftTlbRegimeSlot>; SOFT_TLB_REGIME_SLOTS],
    pending_va_evictions: [GuestVa; SOFT_TLB_PENDING_VA_CAP],
    pending_va_len: u8,
    pending_va_overflow: bool,
}

const _: () = {
    assert!(SoftTlbEntry::SIZE == 16);
    assert!(SoftTlbEntry::TAG_OFFSET == 0);
    assert!(SoftTlbEntry::ADDEND_OFFSET == 8);
    assert!(SoftTlbPlane::BYTE_SIZE == 16 * 1024);
    assert!((TLB_MAX_REGIME_TAG as u64) < 63);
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
            global_flush_generation: 0,
            active_regime_tag: 0,
            next_regime_tag: 1,
            active_regime: None,
            regime_lru_clock: 0,
            regime_slots: [None; SOFT_TLB_REGIME_SLOTS],
            pending_va_evictions: [GuestVa::new(0); SOFT_TLB_PENDING_VA_CAP],
            pending_va_len: 0,
            pending_va_overflow: false,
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
    /// Active 6-bit regime tag currently encoded into JIT/software TLB probes.
    #[must_use]
    pub const fn active_regime_tag(&self) -> u8 {
        self.active_regime_tag
    }
    /// Active pooled regime key, if one has been selected via [`Self::select_regime`].
    #[must_use]
    pub const fn active_regime_key(&self) -> Option<SoftTlbRegimeKey> {
        self.active_regime
    }
    /// Low tag bits (`regime_tag << 6 | mode_tag_bits(mode)`) installed into
    /// the x86 JIT `tlb_tag_bits` slot so JIT probes discriminate PCIDs with
    /// zero extra instructions (#4038).
    #[must_use]
    pub const fn active_tag_bits(&self, mode: CpuAccessMode) -> u64 {
        ((self.active_regime_tag as u64) << TLB_TAG_REGIME_SHIFT) | Self::mode_tag_bits(mode)
    }
    /// Full tag for `va` and `mode` under the currently active regime tag.
    #[must_use]
    pub const fn tag_for_active(&self, va: GuestVa, mode: CpuAccessMode) -> u64 {
        page_base_4k(va) | self.active_tag_bits(mode)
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
        if entry.tag == self.tag_for_active(va, mode) {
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

    pub fn fill_plane_with_leaf_info(
        &mut self,
        access: Access,
        va: GuestVa,
        mode: CpuAccessMode,
        host_page: HostVa,
        leaf_size_bytes: u64,
        is_global: bool,
    ) -> SoftTlbEntry {
        let p = Self::plane_index(access);
        let idx = Self::index_for(va);
        if (self.leaf_shifts[p][idx] & LEAF_SHIFT_MASK) > 12 {
            self.large_page_entries = self.large_page_entries.saturating_sub(1);
        }
        let new_shift = Self::shift_for_leaf_size(leaf_size_bytes);
        if new_shift > 12 {
            self.large_page_entries = self.large_page_entries.saturating_add(1);
        }
        self.leaf_shifts[p][idx] = new_shift | if is_global { LEAF_GLOBAL_BIT } else { 0 };

        let entry = SoftTlbEntry {
            tag: self.tag_for_active(va, mode),
            addend: Self::addend_for(va, host_page),
        };
        self.plane_by_index_mut(p).entries[idx] = entry;
        entry
    }

    fn next_regime_lru(&mut self) -> u64 {
        if let Some(next) = self.regime_lru_clock.checked_add(1) {
            self.regime_lru_clock = next;
            return next;
        }
        // Renormalize on u64 wraparound so LRU ordering stays exact.
        let mut order = [0usize; SOFT_TLB_REGIME_SLOTS];
        let mut count = 0usize;
        for (idx, slot) in self.regime_slots.iter().enumerate() {
            if slot.is_some() {
                order[count] = idx;
                count += 1;
            }
        }
        order[..count].sort_unstable_by_key(|&i| self.regime_slots[i].map_or(0, |s| s.last_used));
        for (rank, &idx) in order[..count].iter().enumerate() {
            if let Some(slot) = &mut self.regime_slots[idx] {
                slot.last_used = (rank as u64) + 1;
            }
        }
        self.regime_lru_clock = (count as u64) + 1;
        self.regime_lru_clock
    }

    fn flush_planes_only(&mut self) {
        if !wrong!(SpaceFlushLeavesLoads) {
            self.read.flush_all();
        }
        if !wrong!(SpaceFlushLeavesStores) {
            self.write.flush_all();
        }
        self.exec.flush_all();
        self.leaf_shifts = [[0u8; SOFT_TLB_ENTRIES]; 3];
        self.large_page_entries = 0;
    }

    /// Allocate a fresh monotonic 6-bit regime tag (`<= TLB_MAX_REGIME_TAG`),
    /// flushing only the TLB planes and repacking surviving slots' tags if
    /// `next_regime_tag` exceeds `62`.
    fn alloc_regime_tag(&mut self, replacing_slot: Option<usize>) -> u8 {
        if self.next_regime_tag <= TLB_MAX_REGIME_TAG {
            let tag = self.next_regime_tag;
            self.next_regime_tag += 1;
            return tag;
        }
        self.flush_planes_only();
        let mut next = 0u8;
        for (idx, slot) in self.regime_slots.iter_mut().enumerate() {
            if Some(idx) == replacing_slot {
                continue;
            }
            if let Some(entry) = slot {
                entry.tag = next;
                next += 1;
            }
        }
        let allocated = next;
        self.next_regime_tag = allocated + 1;
        allocated
    }

    fn evict_non_global_for_tag(&mut self, tag: u8) {
        for p in 0..3 {
            for idx in 0..SOFT_TLB_ENTRIES {
                let entry = self.plane_by_index(p).entries[idx];
                if entry.is_valid()
                    && entry.regime_tag() == tag
                    && (self.leaf_shifts[p][idx] & LEAF_GLOBAL_BIT) == 0
                {
                    self.clear_slot_in_plane(p, idx);
                }
            }
        }
    }

    /// Select (or switch to) `key` in the multi-regime pool (#4038).
    ///
    /// - When `no_flush` is `true` (`CR4.PCIDE == 1 && CR3[63] == 1`) and
    ///   `key` is already pooled, switches `active_regime_tag` in O(1) with
    ///   zero TLB invalidation and without bumping `flush_generation`.
    /// - When `no_flush` is `false` (`CR3[63] == 0`), flushes only the target
    ///   PCID's non-global (`pge == true`) or all (`pge == false`) entries,
    ///   leaving other pooled PCIDs intact.
    /// - If `key.pcid` was previously bound to a different `root_gpa`, replaces
    ///   that slot with a fresh tag (or clears its non-global entries if
    ///   `pge && !no_flush`) so two roots never alias under one PCID.
    pub fn select_regime(
        &mut self,
        key: SoftTlbRegimeKey,
        no_flush: bool,
        pge: bool,
    ) -> SoftTlbRegimeOutcome {
        // 1. Exact (root_gpa, pcid) hit.
        if let Some(slot_idx) = self
            .regime_slots
            .iter()
            .position(|slot| slot.is_some_and(|s| s.key == key))
        {
            let lru = self.next_regime_lru();
            if no_flush {
                let tag = if let Some(slot) = &mut self.regime_slots[slot_idx] {
                    slot.last_used = lru;
                    slot.tag
                } else {
                    0
                };
                self.active_regime_tag = tag;
                self.active_regime = Some(key);
                return SoftTlbRegimeOutcome {
                    tag,
                    hit: true,
                    evicted_regime: None,
                    flushed_target: false,
                };
            }
            let tag = if pge {
                let old_tag = self.regime_slots[slot_idx].map_or(0, |s| s.tag);
                self.evict_non_global_for_tag(old_tag);
                if let Some(slot) = &mut self.regime_slots[slot_idx] {
                    slot.last_used = lru;
                }
                old_tag
            } else {
                let fresh = self.alloc_regime_tag(Some(slot_idx));
                if let Some(slot) = &mut self.regime_slots[slot_idx] {
                    slot.tag = fresh;
                    slot.last_used = lru;
                }
                fresh
            };
            self.active_regime_tag = tag;
            self.active_regime = Some(key);
            self.flush_generation = self.flush_generation.wrapping_add(1);
            return SoftTlbRegimeOutcome {
                tag,
                hit: false,
                evicted_regime: None,
                flushed_target: true,
            };
        }

        // 2. Same PCID with a different root_gpa: never alias roots.
        if let Some(slot_idx) = self
            .regime_slots
            .iter()
            .position(|slot| slot.is_some_and(|s| s.key.pcid == key.pcid))
        {
            let old_key = self.regime_slots[slot_idx].map(|s| s.key);
            let lru = self.next_regime_lru();
            let tag = if pge && !no_flush {
                let old_tag = self.regime_slots[slot_idx].map_or(0, |s| s.tag);
                self.evict_non_global_for_tag(old_tag);
                if let Some(slot) = &mut self.regime_slots[slot_idx] {
                    slot.key = key;
                    slot.last_used = lru;
                }
                old_tag
            } else {
                let fresh = self.alloc_regime_tag(Some(slot_idx));
                if let Some(slot) = &mut self.regime_slots[slot_idx] {
                    slot.key = key;
                    slot.tag = fresh;
                    slot.last_used = lru;
                }
                fresh
            };
            self.active_regime_tag = tag;
            self.active_regime = Some(key);
            self.flush_generation = self.flush_generation.wrapping_add(1);
            return SoftTlbRegimeOutcome {
                tag,
                hit: false,
                evicted_regime: old_key,
                flushed_target: true,
            };
        }

        // 3. Miss: pick a free slot, or LRU-evict the oldest pooled slot.
        let (slot_idx, evicted_regime) =
            if let Some(free) = self.regime_slots.iter().position(Option::is_none) {
                (free, None)
            } else {
                let lru_idx = self
                    .regime_slots
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, slot)| slot.map_or(0, |s| s.last_used))
                    .map_or(0, |(idx, _)| idx);
                (lru_idx, self.regime_slots[lru_idx].map(|s| s.key))
            };
        // Always allocate a fresh tag on a miss (never reuse boot tag 0), so
        // pre-`select_regime` translations filled under tag 0 can never alias
        // the first `MOV CR3` with `NOFLUSH == 1`.
        let tag = self.alloc_regime_tag(Some(slot_idx));
        let lru = self.next_regime_lru();
        self.regime_slots[slot_idx] = Some(SoftTlbRegimeSlot {
            key,
            tag,
            last_used: lru,
        });
        self.active_regime_tag = tag;
        self.active_regime = Some(key);
        if !no_flush || evicted_regime.is_some() {
            self.flush_generation = self.flush_generation.wrapping_add(1);
        }
        SoftTlbRegimeOutcome {
            tag,
            hit: false,
            evicted_regime,
            flushed_target: !no_flush,
        }
    }

    /// Flush all non-global (`G == 0`) entries across all planes while keeping
    /// global (`G == 1`) entries for the active tag (`MOV CR3` with
    /// `CR4.PCIDE == 0 && CR4.PGE == 1`), optionally updating the active slot's
    /// regime key in place so surviving global entries remain reachable under
    /// the new `CR3` root.
    pub fn flush_non_global_for_regime(&mut self, new_regime: Option<SoftTlbRegimeKey>) {
        let keep_tag = self.active_regime_tag;
        let stay = [
            wrong!(SpaceFlushLeavesLoads),
            wrong!(SpaceFlushLeavesStores),
            false,
        ];
        for (p, stays) in stay.into_iter().enumerate() {
            if stays {
                continue;
            }
            for idx in 0..SOFT_TLB_ENTRIES {
                let entry = self.plane_by_index(p).entries[idx];
                if !entry.is_valid() {
                    continue;
                }
                let is_global = (self.leaf_shifts[p][idx] & LEAF_GLOBAL_BIT) != 0;
                if !is_global || entry.regime_tag() != keep_tag {
                    self.clear_slot_in_plane(p, idx);
                }
            }
        }
        for slot in &mut self.regime_slots {
            if slot.is_some_and(|s| s.tag != keep_tag) {
                *slot = None;
            }
        }
        if let Some(key) = new_regime {
            let lru = self.next_regime_lru();
            if let Some(slot) = self
                .regime_slots
                .iter_mut()
                .find(|s| s.is_some_and(|e| e.tag == keep_tag))
            {
                if let Some(entry) = slot {
                    entry.key = key;
                    entry.last_used = lru;
                }
            } else {
                self.regime_slots[0] = Some(SoftTlbRegimeSlot {
                    key,
                    tag: keep_tag,
                    last_used: lru,
                });
            }
            self.active_regime = Some(key);
        }
        self.pending_va_len = 0;
        self.pending_va_overflow = false;
        self.stats.full_flushes += 1;
        self.flush_generation = self.flush_generation.wrapping_add(1);
        self.global_flush_generation = self.global_flush_generation.wrapping_add(1);
    }

    /// Flush all non-global (`G == 0`) entries across all planes while keeping
    /// global (`G == 1`) entries for the active tag.
    pub fn flush_non_global(&mut self) {
        self.flush_non_global_for_regime(None);
    }

    /// Flush all entries in `read`, `write`, and `exec` (`mov cr3` semantics
    /// with `CR4.PGE == 0`, or global TLB shootdown).
    pub fn flush_all(&mut self) {
        self.flush_planes_only();
        self.regime_slots = [None; SOFT_TLB_REGIME_SLOTS];
        self.active_regime_tag = 0;
        self.next_regime_tag = 1;
        self.active_regime = None;
        self.pending_va_len = 0;
        self.pending_va_overflow = false;
        self.stats.full_flushes += 1;
        self.flush_generation = self.flush_generation.wrapping_add(1);
        self.global_flush_generation = self.global_flush_generation.wrapping_add(1);
    }

    /// Flush the entire `write` plane across all 1024 entries (every PCID).
    pub fn flush_write_plane(&mut self) {
        for shift in &mut self.leaf_shifts[1] {
            if (*shift & LEAF_SHIFT_MASK) > 12 {
                self.large_page_entries = self.large_page_entries.saturating_sub(1);
            }
            *shift = 0;
        }
        self.write.flush_all();
        self.stats.write_evictions += 1;
    }

    fn clear_slot_in_plane(&mut self, p: usize, idx: usize) {
        if (self.leaf_shifts[p][idx] & LEAF_SHIFT_MASK) > 12 {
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
                let shift = self.leaf_shifts[p][slot] & LEAF_SHIFT_MASK;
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

    fn record_pending_va_eviction(&mut self, va: GuestVa) {
        if self.pending_va_overflow {
            return;
        }
        let page = GuestVa::new(va.page_base());
        let len = usize::from(self.pending_va_len);
        if self.pending_va_evictions[..len].contains(&page) {
            return;
        }
        if len < SOFT_TLB_PENDING_VA_CAP {
            self.pending_va_evictions[len] = page;
            self.pending_va_len = (len + 1) as u8;
        } else {
            self.pending_va_overflow = true;
            self.global_flush_generation = self.global_flush_generation.wrapping_add(1);
        }
    }

    /// Evict `va` (and any sibling slots of a 2 MiB / 1 GiB leaf covering `va`)
    /// across all planes (`invlpg`), queuing `va` for narrow executable-page
    /// link invalidation instead of bumping `global_flush_generation` (#4036).
    pub fn evict_va(&mut self, va: GuestVa) {
        for p in 0..3 {
            let _ = self.evict_in_plane(p, va);
        }
        self.stats.va_evictions += 1;
        self.flush_generation = self.flush_generation.wrapping_add(1);
        self.record_pending_va_eviction(va);
    }

    /// Drain all queued narrow `INVLPG` page evictions since the last drain
    /// or full flush (#4036).
    pub fn drain_pending_va_evictions(&mut self) -> PendingVaEvictions {
        let out = PendingVaEvictions {
            pages: self.pending_va_evictions,
            len: usize::from(self.pending_va_len),
            overflowed: self.pending_va_overflow,
        };
        self.pending_va_len = 0;
        self.pending_va_overflow = false;
        out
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
    /// translation ([`Self::flush_all`], [`Self::flush_non_global`],
    /// [`Self::evict_va`], [`Self::evict_range`], or a flushing
    /// [`Self::select_regime`]); unlike [`Self::stats`] it is never reset.
    #[must_use]
    pub const fn flush_generation(&self) -> u64 {
        self.flush_generation
    }

    /// Moves only on full/global flushes ([`Self::flush_all`],
    /// [`Self::flush_non_global`], or overflow of the narrow `evict_va` queue).
    /// Multi-regime engines pair this with [`Self::drain_pending_va_evictions`]
    /// and [`crate::block_cache::RegimeChainState::invalidate_va`] so narrow
    /// data-page `INVLPG` and `PCID NOFLUSH=1` switches drop zero links (#4036, #4038).
    #[must_use]
    pub const fn global_flush_generation(&self) -> u64 {
        self.global_flush_generation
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
        let access: crate::tables::LeafAccess = crate::Access::Write;
        assert_eq!(
            core::any::TypeId::of::<crate::Access>(),
            core::any::TypeId::of::<crate::tables::LeafAccess>()
        );
        assert_eq!(access, crate::tables::LeafAccess::Write);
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
            plane.install_page_4k(1, GuestVa::new(0x1001), host_at(0)),
            None
        );
        assert_eq!(
            plane.install_page_4k(1, GuestVa::new(0x1000), HostVa::new(0)),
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
            let idx = SoftTlb::index_for(GuestVa::new(va_page));
            plane
                .install_page_4k(idx, GuestVa::new(va_page), host_page)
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
            !read_storage.lends(ro_va),
            "InlineReadLease::drop must invalidate read plane slot"
        );
        assert!(
            write_storage.is_empty(),
            "InlineWriteLease::drop must flush populated write plane"
        );
        assert!(
            !write_storage.lends(rw_va),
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

    #[test]
    fn soft_tlb_multi_regime_pcid_tagging_never_collides_and_repacks_on_wraparound() {
        let mut tlb = SoftTlb::new();
        let mode = CpuAccessMode::ring3();
        let va_a = GuestVa::new(0x0000_0000_0040_1000);
        let va_b = GuestVa::new(0x0000_0000_0040_2000);
        let h1 = HostVa::new(0x1000_0000);
        let h2 = HostVa::new(0x2000_0000);
        let h3 = HostVa::new(0x3000_0000);

        let r1 = SoftTlbRegimeKey {
            root_gpa: 0x1000,
            pcid: 1,
        };
        let r2 = SoftTlbRegimeKey {
            root_gpa: 0x2000,
            pcid: 2,
        };

        // Pre-populate boot tag 0 BEFORE the first `select_regime`: the first
        // `NOFLUSH=1` switch to `r1` must allocate a fresh tag (`!= 0`) and
        // never alias pre-existing boot translations.
        tlb.fill_plane_with_leaf_info(Access::Read, va_a, mode, h3, PAGE_SIZE_4K, false);
        assert_eq!(
            tlb.probe_readonly(va_a, 8, Access::Read, mode),
            Some(h3.raw())
        );

        let o1 = tlb.select_regime(r1, true, false);
        assert!(!o1.hit);
        assert_ne!(
            o1.tag, 0,
            "first select_regime must not reuse boot tag 0 when pre-switch entries may exist"
        );
        assert!(o1.tag <= TLB_MAX_REGIME_TAG);
        assert_eq!(
            tlb.probe_readonly(va_a, 8, Access::Read, mode),
            None,
            "PCID 1 must never alias pre-select_regime boot tag 0 entries"
        );
        tlb.fill_plane_with_leaf_info(Access::Read, va_a, mode, h1, PAGE_SIZE_4K, false);
        tlb.fill_plane_with_leaf_info(Access::Read, va_b, mode, h3, PAGE_SIZE_4K, true);

        // Switch to PCID 2 with NOFLUSH=1: same VA misses (isolated!), different VA still misses.
        let o2 = tlb.select_regime(r2, true, false);
        assert!(!o2.hit);
        assert_ne!(o1.tag, o2.tag);
        assert_eq!(tlb.probe_readonly(va_a, 8, Access::Read, mode), None);
        tlb.fill_plane_with_leaf_info(Access::Read, va_a, mode, h2, PAGE_SIZE_4K, false);
        assert_eq!(
            tlb.probe_readonly(va_a, 8, Access::Read, mode),
            Some(h2.raw())
        );

        // Switch back to PCID 1 with NOFLUSH=1: hit=true, global_flush_generation unchanged,
        // non-colliding va_b is STILL warm (va_a shared slot index in direct-mapped plane).
        let ggen = tlb.global_flush_generation();
        let o1_again = tlb.select_regime(r1, true, false);
        assert!(o1_again.hit);
        assert_eq!(o1_again.tag, o1.tag);
        assert_eq!(tlb.global_flush_generation(), ggen);
        assert_eq!(
            tlb.probe_readonly(va_b, 8, Access::Read, mode),
            Some(h3.raw())
        );
        // va_a was overwritten by PCID 2's tag in direct-mapped slot -> MUST miss for PCID 1!
        assert_eq!(tlb.probe_readonly(va_a, 8, Access::Read, mode), None);

        // NOFLUSH=0 with PGE=1 on PCID 1 keeps global va_b and clears non-global va_a.
        tlb.fill_plane_with_leaf_info(Access::Read, va_a, mode, h1, PAGE_SIZE_4K, false);
        let o1_flush = tlb.select_regime(r1, false, true);
        assert!(o1_flush.flushed_target);
        assert_eq!(tlb.probe_readonly(va_a, 8, Access::Read, mode), None);
        assert_eq!(
            tlb.probe_readonly(va_b, 8, Access::Read, mode),
            Some(h3.raw())
        );

        // Cycle 200 distinct PCIDs to exercise 6-bit tag wraparound & repacking.
        for i in 10u16..210 {
            let key = SoftTlbRegimeKey {
                root_gpa: u64::from(i) * 0x1000,
                pcid: i,
            };
            let out = tlb.select_regime(key, true, false);
            assert!(out.tag <= TLB_MAX_REGIME_TAG, "tag must never reach 63");
            let tag = tlb.tag_for_active(GuestVa::new(0xffff_ffff_ffff_f000), mode);
            assert_ne!(
                tag, TLB_TAG_INVALID,
                "valid tag must never equal TLB_TAG_INVALID"
            );
        }
    }

    #[test]
    fn soft_tlb_tag_wraparound_flushes_planes_and_prevents_recycled_tag_aliasing() {
        let mut tlb = SoftTlb::new();
        let mode = CpuAccessMode::ring3();
        // Distinct direct-mapped VA slots so entries tagged 0..=3 survive in
        // the planes untouched until 6-bit regime tag wraparound at PCID 63.
        let vas = [
            GuestVa::new(0x0000_0000_0010_0000),
            GuestVa::new(0x0000_0000_0011_0000),
            GuestVa::new(0x0000_0000_0012_0000),
            GuestVa::new(0x0000_0000_0013_0000),
        ];
        let stale_hosts = [
            HostVa::new(0x1100_0000),
            HostVa::new(0x2200_0000),
            HostVa::new(0x3300_0000),
            HostVa::new(0x4400_0000),
        ];
        let key_for = |pcid: u16| SoftTlbRegimeKey {
            root_gpa: (u64::from(pcid) + 1) * 0x1000,
            pcid,
        };

        // Populate boot tag 0 (va[0]) and tags 1..=3 (va[1..=3]) across all 3 planes.
        for access in [Access::Read, Access::Write, Access::Execute] {
            tlb.fill_plane_with_leaf_info(
                access,
                vas[0],
                mode,
                stale_hosts[0],
                PAGE_SIZE_4K,
                false,
            );
        }
        for tag in 1usize..=3 {
            let out = tlb.select_regime(key_for(tag as u16), true, false);
            assert_eq!(out.tag, tag as u8);
            for access in [Access::Read, Access::Write, Access::Execute] {
                tlb.fill_plane_with_leaf_info(
                    access,
                    vas[tag],
                    mode,
                    stale_hosts[tag],
                    PAGE_SIZE_4K,
                    false,
                );
            }
        }

        // Advance regime tags 4..=62 without touching vas[0..=3] so stale tags
        // 0..=3 remain resident in the direct-mapped planes up to wraparound.
        for pcid in 4u16..=62 {
            let out = tlb.select_regime(key_for(pcid), true, false);
            assert_eq!(out.tag, pcid as u8);
        }

        // PCID 63 exhausts 6-bit tags (> 62): `alloc_regime_tag` must call
        // `flush_planes_only()`, repack surviving PCIDs 60..=62 to tags 0..=2,
        // and assign recycled tag 3 to PCID 63 without aliasing `stale_hosts[3]`.
        let out63 = tlb.select_regime(key_for(63), true, false);
        assert_eq!(out63.tag, 3);
        for access in [Access::Read, Access::Write, Access::Execute] {
            assert_eq!(
                tlb.probe_readonly(vas[3], 8, access, mode),
                None,
                "PCID 63 (recycled tag 3) must not alias stale PCID 3 entry on {access:?}"
            );
        }

        // Surviving pooled PCIDs 60..=62 (repacked to tags 0..=2) must likewise
        // never alias stale entries that previously carried tags 0..=2!
        for pcid in 60u16..=62 {
            let out = tlb.select_regime(key_for(pcid), true, false);
            assert!(out.hit, "PCID {pcid} must still be pooled after wraparound");
            let recycled = usize::from(out.tag);
            assert!(recycled < 3);
            for access in [Access::Read, Access::Write, Access::Execute] {
                assert_eq!(
                    tlb.probe_readonly(vas[recycled], 8, access, mode),
                    None,
                    "repacked PCID {pcid} (recycled tag {recycled}) must not alias stale entry on {access:?}"
                );
            }
        }

        // Post-wraparound fills under recycled tag 3 work normally.
        let fresh_host = HostVa::new(0x9900_0000);
        let back63 = tlb.select_regime(key_for(63), true, false);
        assert!(back63.hit);
        assert_eq!(back63.tag, 3);
        tlb.fill_plane_with_leaf_info(Access::Read, vas[3], mode, fresh_host, PAGE_SIZE_4K, false);
        assert_eq!(
            tlb.probe_readonly(vas[3], 8, Access::Read, mode),
            Some(fresh_host.raw())
        );
    }

    #[test]
    fn soft_tlb_narrow_evict_va_queues_pages_and_overflows_fail_closed() {
        let mut tlb = SoftTlb::new();
        let g0 = tlb.global_flush_generation();
        let f0 = tlb.flush_generation();

        tlb.evict_va(GuestVa::new(0x1_0000));
        tlb.evict_va(GuestVa::new(0x1_0abc)); // dedupes to same 4K page
        tlb.evict_va(GuestVa::new(0x2_0000));
        assert_eq!(
            tlb.global_flush_generation(),
            g0,
            "narrow evict_va must NOT bump global_flush_generation"
        );
        assert_eq!(tlb.flush_generation(), f0 + 3);
        let drained = tlb.drain_pending_va_evictions();
        assert!(!drained.overflowed());
        assert_eq!(
            drained.pages(),
            &[GuestVa::new(0x1_0000), GuestVa::new(0x2_0000)]
        );
        assert!(tlb.drain_pending_va_evictions().is_empty());

        // Exceeding SOFT_TLB_PENDING_VA_CAP must fail closed by bumping global_flush_generation!
        for i in 0..=(SOFT_TLB_PENDING_VA_CAP as u64) {
            tlb.evict_va(GuestVa::new(0x10_0000 + i * PAGE_SIZE_4K));
        }
        assert_eq!(tlb.global_flush_generation(), g0 + 1);
        let overflow = tlb.drain_pending_va_evictions();
        assert!(overflow.overflowed());
    }

    #[test]
    fn inline_lease_narrow_evict_va_handles_4k_2m_and_low56_tbi_while_preserving_other_slots() {
        let page_keep = [0x11u8; PAGE_SIZE_4K_USIZE];
        let page_evict = [0x22u8; PAGE_SIZE_4K_USIZE];
        let page_2m = [0x33u8; PAGE_SIZE_4K_USIZE];
        let page_tbi = [0x44u8; PAGE_SIZE_4K_USIZE];

        let va_keep = GuestVa::new(0x0000_0000_0001_0000);
        let va_evict = GuestVa::new(0x0000_0000_0002_0000);
        let va_2m_a = GuestVa::new(0x0000_0000_0040_3000);
        let va_2m_b = GuestVa::new(0x0000_0000_005f_e000);
        let va_tbi = GuestVa::new(0xaa00_0000_0005_0000);

        let mut storage = InlineReadTlbStorage::new();
        let mut lease = storage.lease();

        // Validate-then-mutate: invalid shift refused without installing.
        // SAFETY: stack buffers outlive `lease`.
        let bad_loan = unsafe { InlineRamPage::from_pinned_read_only(NonNull::from(&page_keep)) };
        assert_eq!(
            lease.install_pinned_with_leaf_shift(va_keep, bad_loan, 16),
            None
        );
        assert!(lease.is_empty());

        let install = |lease: &mut InlineReadLease<'_, '_>,
                       va: GuestVa,
                       buf: &[u8; PAGE_SIZE_4K_USIZE],
                       shift: u8| {
            // SAFETY: caller ensures `buf` outlives `lease`.
            let loan = unsafe { InlineRamPage::from_pinned_read_only(NonNull::from(buf)) };
            lease
                .install_pinned_with_leaf_shift(va, loan, shift)
                .expect("valid install")
        };
        let idx_keep = install(&mut lease, va_keep, &page_keep, 12);
        let idx_evict = install(&mut lease, va_evict, &page_evict, 12);
        let idx_2m = install(&mut lease, va_2m_a, &page_2m, 21);
        let idx_tbi = install(&mut lease, va_tbi, &page_tbi, 12);

        // Evict 4 KiB page_evict: keeps everything else intact.
        assert_eq!(lease.evict_va(va_evict, VaMatch::Low56), 1);
        assert!(!lease.view().entry(idx_evict).is_valid());
        assert!(lease.view().entry(idx_keep).is_valid());
        assert!(lease.view().entry(idx_2m).is_valid());
        assert!(lease.view().entry(idx_tbi).is_valid());

        // Evict 2 MiB leaf via a different 4 KiB subpage.
        assert_eq!(lease.evict_va(va_2m_b, VaMatch::Low56), 1);
        assert!(!lease.view().entry(idx_2m).is_valid());
        assert!(lease.view().entry(idx_keep).is_valid());

        // Evict TBI-tagged VA using untagged VA under VaMatch::Low56.
        assert_eq!(
            lease.evict_va(GuestVa::new(0x0000_0000_0005_0000), VaMatch::Low56),
            1
        );
        assert!(!lease.view().entry(idx_tbi).is_valid());
        assert!(lease.view().entry(idx_keep).is_valid());
        assert!(!lease.is_empty());

        // Evicting last remaining entry leaves lease empty.
        assert_eq!(lease.evict_va(va_keep, VaMatch::Low56), 1);
        assert!(lease.is_empty());
    }

    /// Three pages have the same two places, so the one that has been there longest goes. A page never has both.
    #[test]
    fn a_lent_page_has_one_of_two_places() {
        let buf = [0u8; PAGE_SIZE_4K_USIZE];
        let page = |nth: usize| GuestVa::new((1 << 30) + ((nth * LOAN_SETS) << 12) as u64);
        let mut storage = InlineReadTlbStorage::new();
        let mut lease = storage.lease();
        let lend = |lease: &mut InlineReadLease<'_, '_>, nth, shift| {
            // SAFETY: `buf` outlives `lease`.
            let loan = unsafe { InlineRamPage::from_pinned_read_only(NonNull::from(&buf)) };
            let place = lease.install_pinned_with_leaf_shift(page(nth), loan, shift);
            assert!(place.is_some());
        };
        let lent = |lease: &InlineReadLease<'_, '_>| [0, 1, 2].map(|nth| lease.lends(page(nth)));
        for nth in [0, 1, 1] {
            lend(&mut lease, nth, 12);
        }
        assert_eq!(lent(&lease), [true, true, false]);
        lend(&mut lease, 2, 12);
        assert_eq!(lent(&lease), [false, true, true]);
        // Page 1 is in the second place, and gets the first one, which is free.
        assert_eq!(lease.evict_va(page(2), VaMatch::Low56), 1);
        lend(&mut lease, 1, 12);
        assert_eq!(lease.evict_va(page(1), VaMatch::Low56), 1);
        assert!(lease.is_empty());
        // Two addresses of one page, but for the byte that a program may use for itself.
        let tagged = GuestVa::new(page(0).raw() | 0xab << 56);
        lend(&mut lease, 0, 12);
        // SAFETY: as above.
        let loan = unsafe { InlineRamPage::from_pinned_read_only(NonNull::from(&buf)) };
        assert!(lease.install_pinned_4k(tagged, loan).is_some());
        assert_eq!(lease.evict_va(page(0), VaMatch::Low56), 2);
        // And two pieces of one large page.
        lend(&mut lease, 0, 30);
        lend(&mut lease, 1, 30);
        let gone = lease.evict_va(page(3), VaMatch::Low56);
        assert_eq!(gone, 2, "a piece of a large page is still lent");
        assert!(lease.is_empty());
    }
}
