//! Which page-table words a CPL0 descriptor window admits, decided once a
//! page (#3644).
//!
//! A fork prepare loads every word of every table of the parent, verifies
//! each again at publication, and stores every word of the child's and the
//! parent's new tables: about 41,000 word accesses a fork on the vfork/exec
//! row. Whether a word is admitted, and which supervisor alias reaches it, is
//! the same for all 512 words of a page the admitting span wholly holds. So
//! the spans are consulted once for such a page, and its other words cost one
//! compare. On the soft CPU the span checks were 12 of the 21 million blocks
//! the row's forking CPU retired.

use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
use core::ops::Range;
use core::sync::atomic::{AtomicU64, Ordering};

/// A table page whose every word is admitted, with the alias that reaches
/// it: the page's GPA with [`Self::VALID`] set, and [`Self::EXTENT`] when the
/// page is reached through the initial-extent alias instead of the direct
/// window. Zero is no page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AdmittedPage(u64);

impl AdmittedPage {
    const NONE: Self = Self(0);
    const VALID: u64 = 1;
    const EXTENT: u64 = 2;

    /// `page` reached at `mapped`. `None` when `page` is unaligned or
    /// `mapped` is neither retained alias of it.
    fn new(page: u64, mapped: u64) -> Option<Self> {
        if page & 4095 != 0 {
            return None;
        }
        [Self::VALID, Self::VALID | Self::EXTENT]
            .into_iter()
            .map(|bits| Self(page | bits))
            .find(|admitted| admitted.base() == Some(mapped))
    }

    fn base(self) -> Option<u64> {
        let page = self.0 & !4095;
        if self.0 & Self::EXTENT == 0 {
            carrick_el1_abi::X86_CPL0_DIRECT_VA.checked_add(page)
        } else {
            carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA
                .checked_add(page.checked_sub(carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA)?)
        }
    }

    /// The mapped address of the aligned word at `pa`, when it is in this
    /// page. It runs for every table word a fork touches, so it is one
    /// compare and no checked arithmetic: [`Self::new`] already proved the
    /// alias of the whole page.
    #[inline]
    fn word(self, pa: u64) -> Option<u64> {
        const FLAGS: u64 = AdmittedPage::VALID | AdmittedPage::EXTENT;
        // Outside the word index (bits 3..12), `pa` must equal the page, so
        // the difference is exactly this page's flags: any other page, or a
        // set low bit of `pa`, changes it. Without `VALID` bit 0 is forced
        // to differ, so no word of page zero matches an empty slot.
        let differs = ((pa ^ self.0) & !0xff8) | (!self.0 & Self::VALID);
        if differs != self.0 & FLAGS {
            return None;
        }
        let direct = carrick_el1_abi::X86_CPL0_DIRECT_VA;
        let extent = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA
            .wrapping_sub(carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA);
        let through_extent = 0u64.wrapping_sub((self.0 >> 1) & 1);
        Some(pa.wrapping_add(direct ^ ((direct ^ extent) & through_extent)))
    }
}

/// The spans of table words one descriptor window admits. They never change
/// after construction, so a page admitted once stays admitted.
pub(crate) struct TableWordAdmission {
    /// The window's own grants.
    grants: Range<u64>,
    /// The licensed extent spans (the Prepare working suffix and the table
    /// reserve), when the window carries the license.
    extent: Option<[Range<u64>; 2]>,
    /// The page admitted last ([`AdmittedPage`]).
    admitted: AtomicU64,
    /// Words decided from the spans instead of from [`Self::admitted`].
    #[cfg(test)]
    span_admissions: AtomicU64,
}

impl TableWordAdmission {
    pub(crate) fn new(grants: Range<u64>, extent: Option<[Range<u64>; 2]>) -> Self {
        Self {
            grants,
            extent,
            admitted: AtomicU64::new(AdmittedPage::NONE.0),
            #[cfg(test)]
            span_admissions: AtomicU64::new(0),
        }
    }

    /// The admitted span holding the aligned word at `pa`: the grants, the
    /// boot root this window may read, or a licensed extent span.
    fn admitting_span(&self, pa: u64) -> Option<Range<u64>> {
        if pa & 7 != 0 {
            return None;
        }
        let boot_pml4 = carrick_core_abi::X86_CPL0_BOOT_PML4_BASE;
        let source_root = if self.grants.start == 0xd0_0000 {
            Some(boot_pml4..boot_pml4 + 0x1c_0000)
        } else if self.grants.start >= 0x40_00000 {
            Some(boot_pml4..boot_pml4 + 0x1000)
        } else {
            None
        };
        [Some(self.grants.clone()), source_root]
            .into_iter()
            .flatten()
            .chain(self.extent.clone().into_iter().flatten())
            .find(|span| pa >= span.start && pa.checked_add(8).is_some_and(|end| end <= span.end))
    }

    /// The mapped address of the aligned table word at `pa`, or the refusal.
    /// A word of the page admitted last costs one compare. Any other word is
    /// admitted from the spans, and its page is remembered only when the span
    /// that admits the word holds the whole page.
    pub(crate) fn word_address(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
        if let Some(mapped) = AdmittedPage(self.admitted.load(Ordering::Relaxed)).word(pa) {
            return Ok(mapped);
        }
        #[cfg(test)]
        self.span_admissions.fetch_add(1, Ordering::Relaxed);
        let span = self
            .admitting_span(pa)
            .ok_or(DescriptorRefusal::TableOutsidePrimary)?;
        let page = pa & !4095;
        let base = carrick_el1_abi::x86_cpl0_table_alias(carrick_guest_arch::FrameGpa::new(page))
            .ok_or(DescriptorRefusal::TableOutsidePrimary)?
            .raw();
        if span.start <= page
            && page.checked_add(4096).is_some_and(|end| end <= span.end)
            && let Some(admitted) = AdmittedPage::new(page, base)
        {
            self.admitted.store(admitted.0, Ordering::Relaxed);
        }
        Ok(base + (pa & 4095))
    }

    /// The mapped address of the table page at `page` when one admitting
    /// span holds all of its words, so every word of it is admitted exactly
    /// as [`Self::word_address`] admits it (#3894). `None` for a page any
    /// word of which is refused, or that is admitted only word by word.
    pub(crate) fn page_address(&self, page: u64) -> Option<u64> {
        if page & 4095 != 0 {
            return None;
        }
        let end = page.checked_add(4096)?;
        let span = self.admitting_span(page)?;
        if span.start > page || end > span.end {
            return None;
        }
        let base =
            carrick_el1_abi::x86_cpl0_table_alias(carrick_guest_arch::FrameGpa::new(page))?.raw();
        let admitted = AdmittedPage::new(page, base)?;
        self.admitted.store(admitted.0, Ordering::Relaxed);
        Some(base)
    }
}

#[cfg(test)]
mod tests;
