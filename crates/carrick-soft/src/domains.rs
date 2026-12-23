//! Typed addresses and privileges for the software MMU.

use crate::tables::Stage1Leaf;

pub use crate::tables::LeafAccess as Access;

macro_rules! address {
    ($($(#[$about:meta])* $name:ident($raw:ty),)+) => { $(
        $(#[$about])*
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        #[repr(transparent)]
        pub struct $name($raw);
        impl $name {
            pub const fn new(raw: $raw) -> Self {
                Self(raw)
            }
            pub const fn raw(self) -> $raw {
                self.0
            }
        }
    )+ };
}
address! {
    /// An address as the guest's code uses it.
    GuestVa(u64),
    /// Where a page of the guest's memory begins, as its page tables say it.
    FrameGpa(u64),
    /// Where that is in this process.
    HostVa(usize),
}
impl GuestVa {
    pub const fn checked_add(self, offset: u64) -> Option<Self> {
        match self.0.checked_add(offset) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// The first page of a set of page tables.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RootGpa(FrameGpa);
impl RootGpa {
    pub const fn page_aligned(address: FrameGpa) -> Option<Self> {
        if address.raw() & 0xfff == 0 {
            Some(Self(address))
        } else {
            None
        }
    }
    pub const fn address(self) -> FrameGpa {
        self.0
    }
}

pub const PAGE_SHIFT_4K: u32 = 12;
pub const PAGE_SIZE_4K: u64 = 4096;
pub const PAGE_OFFSET_MASK_4K: u64 = PAGE_SIZE_4K - 1;
pub const PAGE_BASE_MASK_4K: u64 = !PAGE_OFFSET_MASK_4K;

/// x86 4 KiB page base for [`GuestVa`].
#[inline]
pub const fn page_base_4k(va: GuestVa) -> u64 {
    va.raw() & PAGE_BASE_MASK_4K
}

/// x86 4 KiB page offset for [`GuestVa`].
#[inline]
pub const fn page_offset_4k(va: GuestVa) -> usize {
    (va.raw() & PAGE_OFFSET_MASK_4K) as usize
}

/// Check if a range `[va, va + len)` crosses a 4 KiB page boundary.
#[inline]
pub const fn crosses_page_4k(va: GuestVa, len: usize) -> bool {
    if len == 0 {
        return false;
    }
    match page_offset_4k(va).checked_add(len) {
        Some(end) => end > (PAGE_SIZE_4K as usize),
        None => true,
    }
}

/// Check whether `va` is a canonical 48-bit x86_64 address.
#[inline]
pub const fn is_canonical_48bit(va: GuestVa) -> bool {
    ((va.raw() as i64) << 16 >> 16) as u64 == va.raw()
}

/// x86 4 KiB page geometry and canonical address helpers for [`GuestVa`].
pub trait X86Page4K {
    fn page_base(self) -> u64;
    fn page_offset(self) -> usize;
    fn crosses_page(self, len: usize) -> bool;
    fn is_canonical_48bit(&self) -> bool;
}

impl X86Page4K for GuestVa {
    #[inline]
    fn page_base(self) -> u64 {
        page_base_4k(self)
    }

    #[inline]
    fn page_offset(self) -> usize {
        page_offset_4k(self)
    }

    #[inline]
    fn crosses_page(self, len: usize) -> bool {
        crosses_page_4k(self, len)
    }

    #[inline]
    fn is_canonical_48bit(&self) -> bool {
        is_canonical_48bit(*self)
    }
}

/// Unauthenticated stage-1 output guest physical address produced by a page-table walk.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stage1Gpa(u64);

impl Stage1Gpa {
    pub(crate) const fn new(raw: u64) -> Self {
        Self(raw)
    }
    pub(crate) fn from_leaf_page<L: Stage1Leaf>(leaf: &L) -> Self {
        Self(leaf.output().raw() & PAGE_BASE_MASK_4K)
    }
    pub(crate) fn from_leaf_base<L: Stage1Leaf>(leaf: &L) -> Self {
        Self(leaf.span().base().raw())
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Extent-authenticated 4 KiB-aligned guest-physical frame address.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthenticatedGpa(u64);

impl AuthenticatedGpa {
    pub(crate) const fn from_authenticated_raw(raw: u64) -> Self {
        Self(raw & PAGE_BASE_MASK_4K)
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Logical owner generation authenticating a physical frame extent against a live stage-1 walk.
///
/// Zero is never a generation, and the successor of the last one is refused
/// rather than wrapped: a wrapped generation could re-authenticate a stale
/// extent record under an identity that was already retired.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerGeneration(core::num::NonZeroU64);

impl OwnerGeneration {
    /// The first generation an owner issues.
    pub const FIRST: Self = Self(core::num::NonZeroU64::MIN);

    pub const fn new(raw: core::num::NonZeroU64) -> Self {
        Self(raw)
    }
    /// `None` for zero, which is never a generation.
    pub const fn from_raw(raw: u64) -> Option<Self> {
        match core::num::NonZeroU64::new(raw) {
            Some(raw) => Some(Self(raw)),
            None => None,
        }
    }
    pub const fn raw(self) -> u64 {
        self.0.get()
    }
    /// The next generation, or `None` once the counter is exhausted.
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// x86 current privilege level supported by Carrick's CPL0/CPL3 execution model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cpl {
    Ring0,
    Ring3,
}

impl Cpl {
    pub const fn from_cs_selector(cs: u16) -> Result<Self, u8> {
        Self::from_ring((cs & 0b11) as u8)
    }
    pub const fn from_ring(ring: u8) -> Result<Self, u8> {
        match ring {
            0 => Ok(Self::Ring0),
            3 => Ok(Self::Ring3),
            other => Err(other),
        }
    }
    pub const fn ring(self) -> u8 {
        if matches!(self, Self::Ring0) { 0 } else { 3 }
    }
    pub const fn is_user(self) -> bool {
        matches!(self, Self::Ring3)
    }
}

/// Architectural CPU paging and access context carried into soft-TLB lookups and page-table walks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CpuAccessMode {
    pub cpl: Cpl,
    pub ac: bool,
    pub cr0_wp: bool,
    pub cr4_smep: bool,
    pub cr4_smap: bool,
    pub efer_nxe: bool,
    pub stack_access: bool,
}

impl CpuAccessMode {
    pub const fn ring0(ac: bool) -> Self {
        Self {
            cpl: Cpl::Ring0,
            ac,
            cr0_wp: true,
            cr4_smep: true,
            cr4_smap: true,
            efer_nxe: true,
            stack_access: false,
        }
    }
    pub const fn ring3() -> Self {
        Self::ring3_with_ac(false)
    }
    pub const fn ring3_with_ac(ac: bool) -> Self {
        Self {
            cpl: Cpl::Ring3,
            ..Self::ring0(ac)
        }
    }
    pub const fn with_cr0_wp(mut self, cr0_wp: bool) -> Self {
        self.cr0_wp = cr0_wp;
        self
    }
    pub const fn with_cr4_smep(mut self, cr4_smep: bool) -> Self {
        self.cr4_smep = cr4_smep;
        self
    }
    pub const fn with_cr4_smap(mut self, cr4_smap: bool) -> Self {
        self.cr4_smap = cr4_smap;
        self
    }
    pub const fn with_efer_nxe(mut self, efer_nxe: bool) -> Self {
        self.efer_nxe = efer_nxe;
        self
    }
    pub const fn with_stack_access(mut self, stack_access: bool) -> Self {
        self.stack_access = stack_access;
        self
    }
}
