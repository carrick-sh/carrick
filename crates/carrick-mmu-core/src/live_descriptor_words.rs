//! ISA-neutral access to a live stage-1 descriptor graph.

use crate::descriptor_refusal::DescriptorRefusal;
use core::sync::atomic::{AtomicU64, Ordering};

/// The bytes of one stage-1 table page on every supported ISA.
pub const TABLE_PAGE: u64 = 4096;

/// The descriptor words of one stage-1 table page.
pub const TABLE_WORDS: usize = (TABLE_PAGE / 8) as usize;

/// A 4 KiB-aligned stage-1 table page physical address whose byte range
/// `[base, base + TABLE_PAGE)` does not wrap `u64`.
///
/// Construct via [`TablePagePa::new`]; raw construction is private so neither
/// misalignment nor range wraparound can reach [`LiveDescriptorWords::table_page_is_zero`]:
///
/// ```compile_fail,E0603
/// use carrick_mmu_core::live_descriptor_words::TablePagePa;
/// let _ = TablePagePa(0x1008);
/// ```
///
/// ```compile_fail,E0451
/// use carrick_mmu_core::live_descriptor_words::TablePagePa;
/// let _ = TablePagePa { 0: 0x1008 };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TablePagePa(u64);

impl TablePagePa {
    /// Validate that `pa` is aligned to [`TABLE_PAGE`] and that `[pa, pa + TABLE_PAGE)`
    /// does not wrap `u64`.
    pub const fn new(pa: u64) -> Option<Self> {
        if pa.is_multiple_of(TABLE_PAGE) && pa.checked_add(TABLE_PAGE).is_some() {
            Some(Self(pa))
        } else {
            None
        }
    }

    /// Return the validated page-aligned base physical address.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// The index of one descriptor word within a 4 KiB table page, always below
/// [`TABLE_WORDS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TableWordIndex(u16);

impl TableWordIndex {
    /// The index of the 8-byte-aligned descriptor word at `pa` within its
    /// table page; `None` for an unaligned `pa`.
    #[inline]
    pub const fn of_word(pa: u64) -> Option<Self> {
        if pa & 7 != 0 {
            return None;
        }
        Some(Self(((pa & (TABLE_PAGE - 1)) >> 3) as u16))
    }

    /// The index `index`, when it is below [`TABLE_WORDS`].
    pub const fn new(index: usize) -> Option<Self> {
        if index < TABLE_WORDS {
            Some(Self(index as u16))
        } else {
            None
        }
    }

    /// The validated index.
    #[inline]
    pub const fn get(self) -> usize {
        // The mask is the identity on a validated index and lets the
        // compiler drop the slice bounds check.
        self.0 as usize & (TABLE_WORDS - 1)
    }
}

/// One wholly admitted live table page, as
/// [`LiveDescriptorWords::resident_table_page`] lends it (#3894).
///
/// The view only offers the two operations the descriptor contract permits
/// on a resident word: an `Acquire` load and the zero-expected `AcqRel`
/// unlinked store. Its storage is private, and it neither indexes,
/// dereferences nor hands out the underlying atomics, so a holder cannot
/// store an arbitrary value with its own ordering or overwrite a nonzero
/// word:
///
/// ```compile_fail,E0608
/// use carrick_mmu_core::live_descriptor_words::{LiveDescriptorWords, TablePagePa};
/// use core::sync::atomic::{AtomicU64, Ordering};
/// fn overwrite(w: &dyn LiveDescriptorWords, p: TablePagePa) {
///     if let Some(page) = w.resident_table_page(p) {
///         let word: &AtomicU64 = &page[0];
///         word.store(1, Ordering::Relaxed);
///     }
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_mmu_core::live_descriptor_words::{LiveDescriptorWords, TablePagePa};
/// use core::sync::atomic::Ordering;
/// fn overwrite(w: &dyn LiveDescriptorWords, p: TablePagePa) {
///     if let Some(page) = w.resident_table_page(p) {
///         page.words[0].store(1, Ordering::Relaxed);
///     }
/// }
/// ```
///
/// ```compile_fail,E0614
/// use carrick_mmu_core::live_descriptor_words::{LiveDescriptorWords, TablePagePa};
/// use core::sync::atomic::Ordering;
/// fn overwrite(w: &dyn LiveDescriptorWords, p: TablePagePa) {
///     if let Some(page) = w.resident_table_page(p) {
///         (*page)[0].store(1, Ordering::Relaxed);
///     }
/// }
/// ```
///
/// The permitted operations:
///
/// ```
/// use carrick_mmu_core::live_descriptor_words::{ResidentTablePage, TableWordIndex};
/// use core::sync::atomic::AtomicU64;
/// let storage = [const { AtomicU64::new(0) }; 512];
/// let page = ResidentTablePage::new(&storage);
/// let word = TableWordIndex::of_word(0x1008).unwrap();
/// assert!(page.store_unlinked(word, 0x8000_0000_0000_0003));
/// assert!(!page.store_unlinked(word, 7), "a nonzero word is refused");
/// assert_eq!(page.load(word), 0x8000_0000_0000_0003);
/// ```
#[derive(Clone, Copy)]
pub struct ResidentTablePage<'a> {
    words: &'a [AtomicU64; TABLE_WORDS],
}

impl<'a> ResidentTablePage<'a> {
    /// Lend the words of one live table page that the caller already holds.
    /// The view grants nothing beyond the storage it is built from.
    #[inline]
    pub const fn new(words: &'a [AtomicU64; TABLE_WORDS]) -> Self {
        Self { words }
    }

    /// `Acquire`-load the word at `index`.
    #[inline]
    pub fn load(&self, index: TableWordIndex) -> u64 {
        self.words[index.get()].load(Ordering::Acquire)
    }

    /// Store `value` into the word at `index` if and only if it is zero
    /// (`AcqRel` on success); false leaves a nonzero word unchanged.
    #[inline]
    pub fn store_unlinked(&self, index: TableWordIndex, value: u64) -> bool {
        self.words[index.get()]
            .compare_exchange(0, value, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

impl core::fmt::Debug for ResidentTablePage<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResidentTablePage")
            .field("base", &(self.words.as_ptr() as usize))
            .finish()
    }
}

/// Hardware access to one live stage-1 table graph by table physical address.
pub trait LiveDescriptorWords {
    /// Load one descriptor; reject addresses outside the admitted table arena.
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal>;
    /// Replace exactly `current` by `new`; false means editor exclusion failed.
    fn compare_exchange(&self, pa: u64, current: u64, new: u64) -> Result<bool, DescriptorRefusal>;
    /// Store into a granted table page unreachable by hardware walkers.
    fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal>;
    /// Make earlier stores visible to table walkers before linking the page.
    fn publish_barrier(&self);
    /// Invalidate this MM's translation for `[va, va + len)`.
    fn invalidate_range(&self, va: u64, len: u64);

    /// Whether every descriptor of the 4 KiB table page at `page` is zero, as
    /// a granted table page must be before a plan links it. The default
    /// loads each word; a backend that resolves an address to its storage
    /// once per page should resolve it once here (#3105: one resolution per
    /// word made a grant's 512-word check most of the carrier's window
    /// supply time).
    fn table_page_is_zero(&self, page: TablePagePa) -> Result<bool, DescriptorRefusal> {
        let base = page.raw();
        for offset in (0..TABLE_PAGE).step_by(8) {
            if self.load(base + offset)? != 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The table page at `page` as one [`ResidentTablePage`], when this
    /// backend admits every word of the page through one resolution (#3894).
    ///
    /// The contract for `Some(view)`: for every [`TableWordIndex`] `i`,
    /// `view.load(i)` is exactly [`Self::load`]`(page + 8 * i)`, and
    /// `view.store_unlinked(i, value)` is exactly
    /// [`Self::store_unlinked`]`(page + 8 * i, value)` (a nonzero current
    /// word is the same refusal). A backend whose `load` or `store_unlinked`
    /// does anything more (maintenance, accounting, a narrower admission)
    /// returns `None`. The default is `None`, so callers fall back to the
    /// per-word methods.
    ///
    /// A fork walks, verifies and stores every word of every table. One
    /// out-of-line resolution per word is most of a fork's guest work on the
    /// soft CPU, where each call and return leaves translated code.
    fn resident_table_page(&self, _page: TablePagePa) -> Option<ResidentTablePage<'_>> {
        None
    }

    /// Opt in to scanning residency occupancy after a failed publication.
    fn observe_residency_failure(&self) -> bool {
        false
    }

    fn descriptor_diagnostic(&self, _event: DescriptorDiagnostic) {}
}

impl<W: LiveDescriptorWords + ?Sized> LiveDescriptorWords for &W {
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
        (**self).load(pa)
    }

    fn compare_exchange(&self, pa: u64, current: u64, new: u64) -> Result<bool, DescriptorRefusal> {
        (**self).compare_exchange(pa, current, new)
    }

    fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
        (**self).store_unlinked(pa, value)
    }

    fn publish_barrier(&self) {
        (**self).publish_barrier();
    }

    fn invalidate_range(&self, va: u64, len: u64) {
        (**self).invalidate_range(va, len);
    }

    fn table_page_is_zero(&self, page: TablePagePa) -> Result<bool, DescriptorRefusal> {
        (**self).table_page_is_zero(page)
    }

    fn resident_table_page(&self, page: TablePagePa) -> Option<ResidentTablePage<'_>> {
        (**self).resident_table_page(page)
    }

    fn observe_residency_failure(&self) -> bool {
        (**self).observe_residency_failure()
    }

    fn descriptor_diagnostic(&self, event: DescriptorDiagnostic) {
        (**self).descriptor_diagnostic(event);
    }
}

/// Where a descriptor plan stopped. A failed walk reports work counted so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DescriptorPlanRefusalSite {
    Walk = 1,
    TableGrants = 2,
    JournalReserve = 3,
    Apply = 4,
}

/// Read-only observations from the live descriptor and grant executors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorDiagnostic {
    ResidencyPublishedBeforeRefusal,
    PlanRefused {
        site: DescriptorPlanRefusalSite,
        reason: DescriptorRefusal,
        op_kind: u64,
        live_stores: usize,
        table_grants: usize,
    },
    ResidencyRefused {
        mm_key: u64,
        va: u64,
        len: u64,
        slots_used: usize,
        slots_total: usize,
    },
}

/// Attach an operation-scoped observer to the same live words and editor.
pub struct ObservedDescriptorWords<'a, W: ?Sized> {
    pub words: &'a W,
    pub observe: Option<&'a dyn Fn(DescriptorDiagnostic)>,
}

impl<W: LiveDescriptorWords + ?Sized> LiveDescriptorWords for ObservedDescriptorWords<'_, W> {
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
        self.words.load(pa)
    }

    fn compare_exchange(&self, pa: u64, current: u64, new: u64) -> Result<bool, DescriptorRefusal> {
        self.words.compare_exchange(pa, current, new)
    }

    fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
        self.words.store_unlinked(pa, value)
    }

    fn publish_barrier(&self) {
        self.words.publish_barrier();
    }

    fn invalidate_range(&self, va: u64, len: u64) {
        self.words.invalidate_range(va, len);
    }

    fn table_page_is_zero(&self, page: TablePagePa) -> Result<bool, DescriptorRefusal> {
        self.words.table_page_is_zero(page)
    }

    fn resident_table_page(&self, page: TablePagePa) -> Option<ResidentTablePage<'_>> {
        self.words.resident_table_page(page)
    }

    fn observe_residency_failure(&self) -> bool {
        self.observe.is_some()
    }

    fn descriptor_diagnostic(&self, event: DescriptorDiagnostic) {
        if let Some(observe) = self.observe {
            observe(event);
        }
    }
}

/// What the exact grant executor observed before publishing the refusal.
/// The event is optional because earlier authorization checks can refuse
/// without entering the descriptor planner or residency publisher.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantRefusalTrace {
    pub residency_published: bool,
    pub event: Option<DescriptorDiagnostic>,
}

impl GrantRefusalTrace {
    pub fn record(&mut self, event: DescriptorDiagnostic) {
        match event {
            DescriptorDiagnostic::ResidencyPublishedBeforeRefusal => {
                self.residency_published = true
            }
            _ => self.event = Some(event),
        }
    }

    pub(crate) fn words(self) -> [u64; 7] {
        let [kind, a, b, c, d, e] = match self.event {
            Some(DescriptorDiagnostic::PlanRefused {
                site,
                reason,
                op_kind,
                live_stores,
                table_grants,
            }) => [
                1,
                site as u64,
                reason as u64,
                op_kind,
                live_stores as u64,
                table_grants as u64,
            ],
            Some(DescriptorDiagnostic::ResidencyRefused {
                mm_key,
                va,
                len,
                slots_used,
                slots_total,
            }) => [2, mm_key, va, len, slots_used as u64, slots_total as u64],
            _ => [0; 6],
        };
        [1 + u64::from(self.residency_published), kind, a, b, c, d, e]
    }

    pub(crate) fn decode([published, kind, a, b, c, d, e]: [u64; 7]) -> Option<Self> {
        let residency_published = match published {
            1 => false,
            2 => true,
            _ => return None,
        };
        let event = match kind {
            0 => None,
            1 => Some(DescriptorDiagnostic::PlanRefused {
                site: match a {
                    1 => DescriptorPlanRefusalSite::Walk,
                    2 => DescriptorPlanRefusalSite::TableGrants,
                    3 => DescriptorPlanRefusalSite::JournalReserve,
                    4 => DescriptorPlanRefusalSite::Apply,
                    _ => return None,
                },
                reason: DescriptorRefusal::from_code(u32::try_from(b).ok()?)?,
                op_kind: c,
                live_stores: usize::try_from(d).ok()?,
                table_grants: usize::try_from(e).ok()?,
            }),
            2 => Some(DescriptorDiagnostic::ResidencyRefused {
                mm_key: a,
                va: b,
                len: c,
                slots_used: usize::try_from(d).ok()?,
                slots_total: usize::try_from(e).ok()?,
            }),
            _ => return None,
        };
        Some(Self {
            residency_published,
            event,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn table_page_pa_rejects_unaligned_and_wrapping_ranges() {
        // Unaligned addresses (including 8-byte-aligned interior word offsets).
        for bad in [
            1u64,
            8,
            0x1001,
            0x1008,
            TABLE_PAGE - 8,
            u64::MAX - 8,
            u64::MAX,
        ] {
            assert_eq!(
                TablePagePa::new(bad),
                None,
                "unaligned address {bad:#x} must be rejected"
            );
        }
        // Page-aligned address whose [pa, pa + TABLE_PAGE) range wraps u64.
        let wrapping_aligned = u64::MAX - TABLE_PAGE + 1;
        assert!(wrapping_aligned.is_multiple_of(TABLE_PAGE));
        assert_eq!(
            TablePagePa::new(wrapping_aligned),
            None,
            "page-aligned wrapping range at {wrapping_aligned:#x} must be rejected"
        );
        // Valid boundaries, including the highest non-wrapping aligned page.
        let highest_valid = u64::MAX - 2 * TABLE_PAGE + 1;
        for good in [0u64, TABLE_PAGE, 0x000f_ffff_ffff_f000, highest_valid] {
            let page = TablePagePa::new(good).expect("valid aligned non-wrapping page");
            assert_eq!(page.raw(), good);
            assert!(page.raw().checked_add(TABLE_PAGE).is_some());
        }
    }

    #[test]
    fn resident_table_page_offers_only_acquire_load_and_zero_expected_store() {
        assert_eq!(TableWordIndex::of_word(0x1004), None);
        assert_eq!(
            TableWordIndex::of_word(0x1ff8).map(TableWordIndex::get),
            Some(511)
        );
        assert_eq!(
            TableWordIndex::of_word(0x2000).map(TableWordIndex::get),
            Some(0)
        );
        assert_eq!(TableWordIndex::new(TABLE_WORDS), None);
        assert_eq!(TableWordIndex::new(511).map(TableWordIndex::get), Some(511));

        let storage = [const { AtomicU64::new(0) }; TABLE_WORDS];
        let page = ResidentTablePage::new(&storage);
        let (low, high) = (
            TableWordIndex::new(0).unwrap(),
            TableWordIndex::new(511).unwrap(),
        );
        let (first, second) = (0x8000_0000_dead_b003, 0x7fff_ffff_0000_0001);
        assert!(page.store_unlinked(high, first));
        // A nonzero word refuses the store and is left exactly as it was.
        assert!(!page.store_unlinked(high, second));
        assert_eq!(page.load(high), first);
        assert_eq!(storage[511].load(Ordering::SeqCst), first);
        assert_eq!(page.load(low), 0, "only the indexed word changed");
        assert!(page.store_unlinked(low, second));
        assert_eq!(storage[0].load(Ordering::SeqCst), second);
    }

    #[test]
    fn observed_descriptor_words_forwards_table_page_is_zero() {
        struct CountingWords {
            loads: Cell<usize>,
            page_checks: Cell<usize>,
            answer: Result<bool, DescriptorRefusal>,
        }
        impl LiveDescriptorWords for CountingWords {
            fn load(&self, _pa: u64) -> Result<u64, DescriptorRefusal> {
                self.loads.set(self.loads.get() + 1);
                Ok(0)
            }
            fn compare_exchange(
                &self,
                _pa: u64,
                _current: u64,
                _new: u64,
            ) -> Result<bool, DescriptorRefusal> {
                Ok(false)
            }
            fn store_unlinked(&self, _pa: u64, _value: u64) -> Result<(), DescriptorRefusal> {
                Ok(())
            }
            fn publish_barrier(&self) {}
            fn invalidate_range(&self, _va: u64, _len: u64) {}
            fn table_page_is_zero(&self, _page: TablePagePa) -> Result<bool, DescriptorRefusal> {
                self.page_checks.set(self.page_checks.get() + 1);
                self.answer
            }
        }

        let page = TablePagePa::new(0x2000).unwrap();
        let observe = |_event: DescriptorDiagnostic| {};
        for answer in [Ok(true), Ok(false), Err(DescriptorRefusal::MissingTable)] {
            let inner = CountingWords {
                loads: Cell::new(0),
                page_checks: Cell::new(0),
                answer,
            };
            let observed = ObservedDescriptorWords {
                words: &inner,
                observe: Some(&observe),
            };
            assert_eq!(observed.table_page_is_zero(page), answer);
            assert_eq!(
                inner.page_checks.get(),
                1,
                "ObservedDescriptorWords must forward table_page_is_zero"
            );
            assert_eq!(
                inner.loads.get(),
                0,
                "ObservedDescriptorWords must not fall back to the 512-word load loop"
            );
        }
    }
}
