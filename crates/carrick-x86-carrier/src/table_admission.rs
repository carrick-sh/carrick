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

    /// The mapped address of the aligned word at `pa`, when it is in this page.
    #[inline]
    fn word(self, pa: u64) -> Option<u64> {
        if self.0 & Self::VALID == 0 || pa & 7 != 0 || (pa ^ self.0) & !4095 != 0 {
            return None;
        }
        Some(self.base()? + (pa & 4095))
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
}

#[cfg(test)]
mod tests {
    use super::{AdmittedPage, TableWordAdmission};
    use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
    use core::sync::atomic::Ordering;

    const DIRECT: u64 = carrick_el1_abi::X86_CPL0_DIRECT_VA;
    // A grant window that starts and ends inside a page.
    const START: u64 = 0x120_0800;
    const END: u64 = 0x120_3800;

    fn words() -> TableWordAdmission {
        TableWordAdmission::new(START..END, None)
    }

    fn admissions(words: &TableWordAdmission) -> u64 {
        words.span_admissions.load(Ordering::Relaxed)
    }

    fn remembered(words: &TableWordAdmission) -> u64 {
        words.admitted.load(Ordering::Relaxed)
    }

    /// The cost contract (#3644): a fork prepare loads all 512 words of a
    /// table, then verifies and stores them again. The page is admitted from
    /// the spans once; with no remembered page every word is (1,536 here).
    #[test]
    fn a_whole_table_is_admitted_from_the_spans_once() {
        let words = words();
        let table = 0x120_1000;
        for pass in 0..3 {
            for index in 0..512 {
                let pa = table + index * 8;
                assert_eq!(words.word_address(pa), Ok(DIRECT + pa), "pass {pass}");
            }
        }
        assert_eq!(admissions(&words), 1);
        // A second table costs one more, and returning to the first one more.
        assert_eq!(words.word_address(0x120_2ff8), Ok(DIRECT + 0x120_2ff8));
        assert_eq!(words.word_address(0x120_1008), Ok(DIRECT + 0x120_1008));
        assert_eq!(admissions(&words), 3);
    }

    /// A remembered page admits only its own aligned words. A word of a page
    /// outside every span, an unaligned word of the remembered page, and a
    /// page whose low bits match under a high bit are refused, and the
    /// remembered page is unchanged.
    #[test]
    fn a_remembered_page_admits_nothing_outside_itself() {
        let words = words();
        assert_eq!(words.word_address(0x120_1000), Ok(DIRECT + 0x120_1000));
        let before = remembered(&words);
        assert_eq!(before, 0x120_1000 | AdmittedPage::VALID);
        for refused in [
            0x120_4000u64,
            0x11f_f000,
            0x120_1004,
            0x120_1001,
            0xffff_ffff_ffff_f000,
            0x8000_0000_0120_1000,
            0x0000_0001_0120_1000,
        ] {
            assert_eq!(
                words.word_address(refused),
                Err(DescriptorRefusal::TableOutsidePrimary),
                "{refused:#x}"
            );
            assert_eq!(remembered(&words), before, "{refused:#x}");
        }
    }

    /// A page the window only partly covers is never remembered: each of its
    /// admitted words is decided from the spans, and its words outside the
    /// window stay refused.
    #[test]
    fn a_partly_admitted_page_is_decided_word_by_word() {
        let words = words();
        // The first page: 0x120_0000..0x120_0800 is outside the window.
        assert_eq!(words.word_address(0x120_0800), Ok(DIRECT + 0x120_0800));
        assert_eq!(remembered(&words), AdmittedPage::NONE.0);
        assert_eq!(
            words.word_address(0x120_07f8),
            Err(DescriptorRefusal::TableOutsidePrimary)
        );
        // The last page: 0x120_3800..0x120_4000 is outside the window.
        assert_eq!(words.word_address(0x120_37f8), Ok(DIRECT + 0x120_37f8));
        assert_eq!(remembered(&words), AdmittedPage::NONE.0);
        assert_eq!(
            words.word_address(0x120_3800),
            Err(DescriptorRefusal::TableOutsidePrimary)
        );
        assert_eq!(admissions(&words), 4);
    }

    /// A licensed extent page is reached through the extent alias, the same
    /// when remembered as when decided from the spans, and an extent page
    /// outside the license is refused beside a remembered one.
    #[test]
    fn an_extent_page_keeps_its_extent_alias_when_remembered() {
        let gpa = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA;
        let va = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA;
        let words = TableWordAdmission::new(
            0x120_0000..0x120_1000,
            Some([gpa + 0x3000..gpa + 0x5000, gpa + 0x1000..gpa + 0x3000]),
        );
        let pa = gpa + 0x4ff8;
        assert_eq!(words.word_address(pa), Ok(va + 0x4ff8));
        assert_eq!(
            remembered(&words),
            (gpa + 0x4000) | AdmittedPage::VALID | AdmittedPage::EXTENT
        );
        assert_eq!(words.word_address(pa - 8), Ok(va + 0x4ff0));
        assert_eq!(admissions(&words), 1);
        assert_eq!(
            words.word_address(gpa + 0x5000),
            Err(DescriptorRefusal::TableOutsidePrimary)
        );
        assert_eq!(
            words.word_address(gpa),
            Err(DescriptorRefusal::TableOutsidePrimary)
        );
        // An address that is neither alias of the page, and an unaligned
        // page, are never remembered.
        assert_eq!(AdmittedPage::new(gpa + 0x4000, va + 0x5000), None);
        assert_eq!(AdmittedPage::new(gpa + 0x4008, va + 0x4008), None);
    }

    /// The boot root is readable through a production window (grants at
    /// 0xd0_0000) across its whole arena, and through a live window (grants
    /// at or above 64 MiB) for its first page only.
    #[test]
    fn the_boot_root_window_follows_the_grant_base() {
        let boot = carrick_core_abi::X86_CPL0_BOOT_PML4_BASE;
        let production = TableWordAdmission::new(0xd0_0000..0xd0_1000, None);
        assert_eq!(
            production.word_address(boot + 0x1b_fff8),
            Ok(DIRECT + boot + 0x1b_fff8)
        );
        assert_eq!(
            production.word_address(boot + 0x1c_0000),
            Err(DescriptorRefusal::TableOutsidePrimary)
        );
        let live = TableWordAdmission::new(0x400_0000..0x400_1000, None);
        assert_eq!(live.word_address(boot + 0xff8), Ok(DIRECT + boot + 0xff8));
        assert_eq!(
            live.word_address(boot + 0x1000),
            Err(DescriptorRefusal::TableOutsidePrimary)
        );
        let other = TableWordAdmission::new(0x120_0000..0x120_1000, None);
        assert_eq!(
            other.word_address(boot),
            Err(DescriptorRefusal::TableOutsidePrimary)
        );
    }
}
