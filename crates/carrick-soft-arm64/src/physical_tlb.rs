//! Stage-1 page translations for a soft engine that serves guest physical
//! accesses through its memory provider. A hit grants no host pointer or
//! backing lifetime. The provider still checks and serves the physical access.

use alloc::{boxed::Box, vec};
use carrick_soft::{
    GuestVa, LeafAccess, PAGE_BASE_MASK_4K, PAGE_OFFSET_MASK_4K, SOFT_TLB_ENTRIES, SoftTlb, VaMatch,
};
use carrick_wire::{Gpa, wrong};
use core::ops::Range;

/// Each [`LeafAccess`] has entries of its own.
const ACCESSES: usize = 3;
/// So many places a page has, and it shares them with every page that has the same last bits in its number. With one place
/// each, two pages that a loop reads by turns would cost a walk every time.
const PLACES: usize = 4;
const SETS: usize = SOFT_TLB_ENTRIES / PLACES;

#[derive(Clone, Copy)]
struct Entry<Mode, Attr> {
    guest_page: GuestVa,
    physical_page: Gpa,
    mode: Mode,
    attr: Attr,
    leaf_shift: u8,
    global: bool,
}

type BankEntries<Mode, Attr> = Box<[Option<Entry<Mode, Attr>>]>;

/// Which large pages a bank may have pieces of. A flush of one page looks for the other pieces only then, because it has
/// to look at every entry. Two pages can share a bit, and a bit stays when its page goes by itself, so a set one says
/// little, but a clear one is certain.
#[derive(Clone, Copy, Default)]
struct LargePages {
    /// One bit for each page of 2 MiB in 1 GiB, and one for each of 1 GiB in 512 GiB. A kernel's half has its own.
    seen: [[[u64; 8]; 2]; 2],
}

impl LargePages {
    /// Its word and its bit. They come from the bits of the address that each [`VaMatch`] compares.
    fn place(&mut self, va: GuestVa, leaf_shift: u8) -> (&mut u64, u64) {
        let page = (va.raw() >> leaf_shift) as usize % 512;
        let upper = (va.raw() >> 55) as usize & 1;
        let words = &mut self.seen[usize::from(leaf_shift == 30)][upper];
        (&mut words[page / 64], 1 << (page % 64))
    }

    fn add(&mut self, va: GuestVa, leaf_shift: u8) {
        let largest = if wrong!(ForgetsHugePages) { 21 } else { 30 };
        if leaf_shift > 12 && leaf_shift <= largest && !wrong!(ForgetsLargePages) {
            let (word, bit) = self.place(va, leaf_shift);
            *word |= bit;
        }
    }

    fn may_have(&mut self, va: GuestVa) -> bool {
        [21, 30].iter().any(|&shift| {
            let (word, bit) = self.place(va, shift);
            *word & bit != 0
        })
    }
}

struct RegimeBank<Regime, Mode, Attr> {
    regime: Option<Regime>,
    last_used: u64,
    large: LargePages,
    entries: Option<BankEntries<Mode, Attr>>,
}

impl<Regime, Mode: Copy, Attr: Copy> RegimeBank<Regime, Mode, Attr> {
    const fn empty() -> Self {
        Self {
            regime: None,
            last_used: 0,
            large: LargePages {
                seen: [[[0; 8]; 2]; 2],
            },
            entries: None,
        }
    }

    fn clear_entries(&mut self) {
        if let Some(entries) = &mut self.entries {
            for (at, entry) in entries.iter_mut().enumerate() {
                if at % PLACES == 0 || !wrong!(FullFlushLeavesOtherPlaces) {
                    *entry = None;
                }
            }
        }
        self.large = LargePages::default();
    }

    fn clear_all(&mut self) {
        self.regime = None;
        self.last_used = 0;
        self.clear_entries();
    }
}

/// Stage-1 physical translation cache supporting `SLOTS`
/// concurrently pooled translation regimes (ASIDs/PCIDs) with LRU eviction,
/// narrow VA/ASID invalidation, global (`nG == 0`) tracking, and large-page
/// (`2 MiB` / `1 GiB`) subpage eviction (#4036, #4038).
///
/// Separate access planes ensure a successful read cannot authorize a write
/// or a fetch. Each entry can carry an ISA-specific attribute `Attr` (such as
/// stage-1 memory type for unaligned/DC ZVA checks).
///
/// Fields are private so nobody can forge cached translations or memory attributes.
pub struct PhysicalTlb<Regime, Mode, Attr = (), const SLOTS: usize = 1> {
    banks: [RegimeBank<Regime, Mode, Attr>; SLOTS],
    active: Option<usize>,
    lru_clock: u64,
    /// How often a flush of one page has looked at every entry of a bank.
    #[cfg(test)]
    searches: u64,
}

impl<Regime: Eq, Mode: Copy + Eq, Attr: Copy, const SLOTS: usize> Default
    for PhysicalTlb<Regime, Mode, Attr, SLOTS>
{
    fn default() -> Self {
        const {
            assert!(SLOTS >= 1 && SLOTS <= 16);
        }
        Self {
            banks: core::array::from_fn(|_| RegimeBank::empty()),
            active: None,
            lru_clock: 0,
            #[cfg(test)]
            searches: 0,
        }
    }
}

impl<Regime: Eq, Mode: Copy + Eq, Attr: Copy, const SLOTS: usize>
    PhysicalTlb<Regime, Mode, Attr, SLOTS>
{
    fn plane_index(access: LeafAccess) -> usize {
        match access {
            LeafAccess::Read => 0,
            LeafAccess::Write => 1,
            LeafAccess::Execute => 2,
        }
    }

    /// The places of a page.
    fn places(va: GuestVa, plane: usize) -> Range<usize> {
        let first = plane * SOFT_TLB_ENTRIES + SoftTlb::index_for(va) % SETS * PLACES;
        first..first + PLACES
    }

    fn next_lru_tick(&mut self) -> u64 {
        if let Some(next) = self.lru_clock.checked_add(1) {
            self.lru_clock = next;
            return next;
        }
        let mut order = [0usize; SLOTS];
        let mut count = 0usize;
        for (idx, bank) in self.banks.iter().enumerate() {
            if bank.regime.is_some() {
                order[count] = idx;
                count += 1;
            }
        }
        order[..count].sort_unstable_by_key(|&i| self.banks[i].last_used);
        for (rank, &idx) in order[..count].iter().enumerate() {
            self.banks[idx].last_used = (rank as u64) + 1;
        }
        self.lru_clock = (count as u64) + 1;
        self.lru_clock
    }

    #[cfg(test)]
    /// Number of translation regimes currently resident in the pool.
    #[must_use]
    pub fn occupied_regimes(&self) -> usize {
        self.banks.iter().filter(|b| b.regime.is_some()).count()
    }

    /// Global TLB invalidation across every pooled regime (`TLBI VMALLE1*`).
    pub fn invalidate(&mut self) {
        for bank in &mut self.banks {
            bank.clear_all();
        }
        self.active = None;
    }

    fn select_bank(&mut self, regime: Regime) -> usize {
        if let Some(active) = self.active
            && self.banks[active].regime.as_ref() == Some(&regime)
        {
            let tick = self.next_lru_tick();
            self.banks[active].last_used = tick;
            return active;
        }
        if let Some(found) = self
            .banks
            .iter()
            .position(|bank| bank.regime.as_ref() == Some(&regime))
        {
            let tick = self.next_lru_tick();
            self.banks[found].last_used = tick;
            self.active = Some(found);
            return found;
        }
        let chosen = if let Some(free) = self.banks.iter().position(|bank| bank.regime.is_none()) {
            free
        } else {
            self.banks
                .iter()
                .enumerate()
                .min_by_key(|(_, bank)| bank.last_used)
                .map_or(0, |(idx, _)| idx)
        };
        let tick = self.next_lru_tick();
        let bank = &mut self.banks[chosen];
        bank.clear_entries();
        bank.regime = Some(regime);
        bank.last_used = tick;
        self.active = Some(chosen);
        chosen
    }

    /// Install or select `regime` and probe its page, permission mode,
    /// attribute, and stage-1 leaf shift (`12`, `21`, or `30`).
    pub fn probe_with_leaf(
        &mut self,
        regime: Regime,
        va: GuestVa,
        access: LeafAccess,
        mode: Mode,
    ) -> Option<(Gpa, Attr, u8, bool)> {
        let bank_idx = self.select_bank(regime);
        let entries = self.banks[bank_idx].entries.as_deref()?;
        let guest_page = GuestVa::new(va.raw() & PAGE_BASE_MASK_4K);
        let entry = (entries[Self::places(va, Self::plane_index(access))].iter())
            .flatten()
            .find(|entry| entry.guest_page == guest_page && entry.mode == mode)?;
        Some((
            Gpa(entry.physical_page.0 | (va.raw() & PAGE_OFFSET_MASK_4K)),
            entry.attr,
            entry.leaf_shift,
            entry.global,
        ))
    }

    #[cfg(test)]
    /// Install or select `regime` and probe its page, permission mode, and attribute.
    pub fn probe_with_attr(
        &mut self,
        regime: Regime,
        va: GuestVa,
        access: LeafAccess,
        mode: Mode,
    ) -> Option<(Gpa, Attr)> {
        self.probe_with_leaf(regime, va, access, mode)
            .map(|(gpa, attr, _, _)| (gpa, attr))
    }

    #[cfg(test)]
    /// Install or select `regime` and probe its page and permission mode.
    pub fn probe(
        &mut self,
        regime: Regime,
        va: GuestVa,
        access: LeafAccess,
        mode: Mode,
    ) -> Option<Gpa> {
        self.probe_with_leaf(regime, va, access, mode)
            .map(|(gpa, _, _, _)| gpa)
    }

    /// Fill the active regime installed by the preceding probe with full leaf
    /// metadata (`attr`, `leaf_shift` in `{12, 21, 30}`, `global` = `nG == 0`).
    ///
    /// Validate-then-mutate: returns `false` without mutating state if no
    /// regime is active, `leaf_shift` is invalid, or `va`/`output` page offsets
    /// disagree.
    #[expect(clippy::too_many_arguments, reason = "imported")]
    pub fn fill_with_leaf(
        &mut self,
        va: GuestVa,
        access: LeafAccess,
        mode: Mode,
        output: Gpa,
        attr: Attr,
        leaf_shift: u8,
        global: bool,
    ) -> bool {
        let Some(bank_idx) = self.active else {
            return false;
        };
        if !matches!(leaf_shift, 12 | 21 | 30) {
            return false;
        }
        if (va.raw() & PAGE_OFFSET_MASK_4K) != (output.0 & PAGE_OFFSET_MASK_4K) {
            return false;
        }
        let guest_page = GuestVa::new(va.raw() & PAGE_BASE_MASK_4K);
        let bank = &mut self.banks[bank_idx];
        let entries = bank
            .entries
            .get_or_insert_with(|| vec![None; SOFT_TLB_ENTRIES * ACCESSES].into_boxed_slice());
        bank.large.add(va, leaf_shift);
        let places = &mut entries[Self::places(va, Self::plane_index(access))];
        // Its own old place, or else a free one, or else that of the page which has been here longest. The others move on by one.
        let same = |entry: &Entry<Mode, Attr>| entry.guest_page == guest_page && entry.mode == mode;
        let end = (places
            .iter()
            .position(|place| place.as_ref().is_some_and(same)))
        .or_else(|| places.iter().position(Option::is_none))
        .filter(|_| !wrong!(PagesHaveOnePlace))
        .unwrap_or(if wrong!(PagesHaveOnePlace) {
            0
        } else {
            PLACES - 1
        });
        places[..=end].rotate_right(1);
        places[0] = Some(Entry {
            guest_page,
            physical_page: Gpa(output.0 & PAGE_BASE_MASK_4K),
            mode,
            attr,
            leaf_shift,
            global,
        });
        true
    }

    #[cfg(test)]
    /// Fill the regime installed by the preceding probe with an attribute and
    /// default 4 KiB non-global metadata.
    pub fn fill_with_attr(
        &mut self,
        va: GuestVa,
        access: LeafAccess,
        mode: Mode,
        output: Gpa,
        attr: Attr,
    ) {
        let ok = self.fill_with_leaf(va, access, mode, output, attr, 12, false);
        debug_assert!(ok, "PhysicalTlb::fill_with_attr preconditions violated");
    }

    /// Narrowly evict translations covering `va` across all pooled regimes
    /// (`TLBI VAE1*`, `TLBI VAAE1*`, `TLBI VALE1*`, `TLBI VAALE1*`, #4036).
    ///
    /// Global (`global == true`, i.e., AArch64 `nG == 0`) entries covering
    /// `va` are evicted in **every** pooled regime. Non-global entries covering
    /// `va` are evicted in every regime for which `matches_non_global_regime`
    /// returns `true`. All unrelated virtual addresses stay warm.
    pub fn evict_va(
        &mut self,
        va: GuestVa,
        match_kind: VaMatch,
        mut matches_non_global_regime: impl FnMut(&Regime) -> bool,
    ) -> usize {
        let mut evicted = 0usize;
        for bank in &mut self.banks {
            let Some(regime) = bank.regime.as_ref() else {
                continue;
            };
            let regime_matches = matches_non_global_regime(regime);
            let Some(entries) = bank.entries.as_deref_mut() else {
                continue;
            };
            for plane in 0..ACCESSES {
                for (nth, place) in entries[Self::places(va, plane)].iter_mut().enumerate() {
                    if let Some(entry) = *place
                        && (entry.global || regime_matches)
                        && match_kind.covers(entry.guest_page.raw(), va.raw(), 12)
                        && !(nth > 0 && wrong!(PageFlushLeavesOtherPlaces))
                    {
                        *place = None;
                        evicted += 1;
                    }
                }
            }
            if bank.large.may_have(va) {
                let mut left = LargePages::default();
                #[cfg(test)]
                {
                    self.searches += 1;
                }
                for slot in entries.iter_mut() {
                    let Some(entry) = *slot else { continue };
                    if entry.leaf_shift > 12
                        && (entry.global || regime_matches)
                        && match_kind.covers(entry.guest_page.raw(), va.raw(), entry.leaf_shift)
                    {
                        *slot = None;
                        evicted += 1;
                    } else if !wrong!(OneFlushForgetsTheOthers) {
                        left.add(entry.guest_page, entry.leaf_shift);
                    }
                }
                bank.large = left;
            }
        }
        evicted
    }

    /// Evict all non-global (`global == false`) translations in every pooled
    /// regime matching `matches_regime` (`TLBI ASIDE1*`, #4038), preserving
    /// global (`nG == 0`) entries and all non-matching regimes.
    pub fn evict_non_global_where(
        &mut self,
        mut matches_regime: impl FnMut(&Regime) -> bool,
    ) -> usize {
        let mut evicted = 0usize;
        for bank in &mut self.banks {
            let Some(regime) = bank.regime.as_ref() else {
                continue;
            };
            if !matches_regime(regime) {
                continue;
            }
            let Some(entries) = bank.entries.as_deref_mut() else {
                continue;
            };
            for (at, slot) in entries.iter_mut().enumerate() {
                if let Some(entry) = *slot
                    && !entry.global
                    && !(at % PLACES > 0 && wrong!(SpaceFlushLeavesOtherPlaces))
                {
                    *slot = None;
                    evicted += 1;
                }
            }
        }
        evicted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_regime_physical_tlb_pools_asids_isolates_same_va_and_lru_evicts() {
        let mut tlb: PhysicalTlb<u16, u8, u8, 4> = PhysicalTlb::default();
        let shared_va = GuestVa::new(0x0000_0040_1234);

        // Fill 4 distinct regimes mapping the exact same VA to 4 distinct GPAs.
        for asid in 1u16..=4 {
            assert_eq!(tlb.probe(asid, shared_va, LeafAccess::Read, 1), None);
            let gpa = Gpa(u64::from(asid) * 0x10_0000 + 0x234);
            assert!(tlb.fill_with_leaf(shared_va, LeafAccess::Read, 1, gpa, asid as u8, 12, false));
        }
        assert_eq!(tlb.occupied_regimes(), 4);

        // All 4 regimes hit simultaneously with strict isolation.
        for asid in [1u16, 2, 3, 4, 2, 1, 4, 3] {
            let expected = (
                Gpa(u64::from(asid) * 0x10_0000 + 0x234),
                asid as u8,
                12,
                false,
            );
            assert_eq!(
                tlb.probe_with_leaf(asid, shared_va, LeafAccess::Read, 1),
                Some(expected)
            );
        }

        // Touch order ended with [2, 1, 4, 3] -> ASID 2 is LRU.
        // Adding ASID 5 must evict ONLY ASID 2 while keeping 1, 4, 3 warm.
        assert_eq!(tlb.probe(5, shared_va, LeafAccess::Read, 1), None);
        assert!(tlb.fill_with_leaf(shared_va, LeafAccess::Read, 1, Gpa(0x50_0234), 5, 12, false));
        assert_eq!(
            tlb.probe(1, shared_va, LeafAccess::Read, 1),
            Some(Gpa(0x10_0234))
        );
        assert_eq!(
            tlb.probe(3, shared_va, LeafAccess::Read, 1),
            Some(Gpa(0x30_0234))
        );
        assert_eq!(
            tlb.probe(4, shared_va, LeafAccess::Read, 1),
            Some(Gpa(0x40_0234))
        );
        assert_eq!(
            tlb.probe(5, shared_va, LeafAccess::Read, 1),
            Some(Gpa(0x50_0234))
        );
        assert_eq!(
            tlb.probe(2, shared_va, LeafAccess::Read, 1),
            None,
            "LRU-evicted ASID 2 must miss"
        );
    }

    #[test]
    fn narrow_evict_va_handles_global_large_pages_and_low56_tbi_while_preserving_other_pages() {
        let mut tlb: PhysicalTlb<u16, u8, (), 4> = PhysicalTlb::default();
        let va_global = GuestVa::new(0xffff_8000_0001_0000);
        let va_private = GuestVa::new(0x0000_0000_0002_0000);
        let va_keep = GuestVa::new(0x0000_0000_0003_0000);
        let va_2m_sub = GuestVa::new(0x0000_0000_0040_5000);
        let va_2m_other_sub = GuestVa::new(0x0000_0000_005f_f000);
        let va_tbi_tagged = GuestVa::new(0xab00_0000_0004_0000);

        for asid in [1u16, 2] {
            let _ = tlb.probe(asid, va_global, LeafAccess::Execute, 0);
            assert!(tlb.fill_with_leaf(
                va_global,
                LeafAccess::Execute,
                0,
                Gpa(0x10_0000),
                (),
                12,
                true, // global (nG=0)
            ));
            assert!(tlb.fill_with_leaf(
                va_private,
                LeafAccess::Read,
                0,
                Gpa(u64::from(asid) * 0x20_0000),
                (),
                12,
                false,
            ));
            assert!(tlb.fill_with_leaf(
                va_keep,
                LeafAccess::Read,
                0,
                Gpa(u64::from(asid) * 0x30_0000),
                (),
                12,
                false,
            ));
        }
        let _ = tlb.probe(1, va_2m_sub, LeafAccess::Execute, 0);
        assert!(tlb.fill_with_leaf(
            va_2m_sub,
            LeafAccess::Execute,
            0,
            Gpa(0x80_5000),
            (),
            21,
            false,
        ));
        assert!(tlb.fill_with_leaf(
            va_tbi_tagged,
            LeafAccess::Read,
            0,
            Gpa(0x90_0000),
            (),
            12,
            false,
        ));

        // 1. Single-ASID VAE1 on a global page must evict BOTH ASID 1 and ASID 2.
        assert_eq!(
            tlb.evict_va(va_global, VaMatch::Low56, |&a| a == 1),
            2,
            "global entry must be evicted across all ASIDs"
        );
        assert_eq!(tlb.probe(1, va_global, LeafAccess::Execute, 0), None);
        assert_eq!(tlb.probe(2, va_global, LeafAccess::Execute, 0), None);
        // Untouched pages remain warm.
        assert!(tlb.probe(1, va_keep, LeafAccess::Read, 0).is_some());
        assert!(tlb.probe(2, va_keep, LeafAccess::Read, 0).is_some());

        // 2. Single-ASID VAE1 on a non-global page evicts ONLY ASID 1, preserving ASID 2.
        assert_eq!(tlb.evict_va(va_private, VaMatch::Low56, |&a| a == 1), 1);
        assert_eq!(tlb.probe(1, va_private, LeafAccess::Read, 0), None);
        assert_eq!(
            tlb.probe(2, va_private, LeafAccess::Read, 0),
            Some(Gpa(0x40_0000))
        );

        // 3. Evicting a different 4 KiB subpage of the 2 MiB leaf evicts va_2m_sub.
        assert_eq!(
            tlb.evict_va(va_2m_other_sub, VaMatch::Low56, |&a| a == 1),
            1,
            "a piece of a large page is still there"
        );
        assert_eq!(tlb.probe(1, va_2m_sub, LeafAccess::Execute, 0), None);

        // A piece of a large page is still there, and only a flush that could be for it looks for it.
        let _ = tlb.probe(1, va_2m_sub, LeafAccess::Execute, 0);
        assert!(tlb.fill_with_leaf(
            va_2m_sub,
            LeafAccess::Execute,
            0,
            Gpa(0x40_5000),
            (),
            21,
            true
        ));
        let before = tlb.searches;
        assert_eq!(
            tlb.evict_va(GuestVa::new(0x7000_0000), VaMatch::Low56, |_| true),
            0
        );
        assert_eq!(
            tlb.searches, before,
            "a flush of another page searched everything"
        );
        assert_eq!(tlb.evict_va(va_2m_other_sub, VaMatch::Low56, |_| false), 1);

        // 4. Low56 eviction with untagged VA evicts the TBI-tagged entry.
        assert_eq!(
            tlb.evict_va(GuestVa::new(0x0000_0000_0004_0000), VaMatch::Low56, |&a| a
                == 1),
            1
        );
        assert_eq!(tlb.probe(1, va_tbi_tagged, LeafAccess::Read, 0), None);

        // 5. TLBI ASIDE1 on ASID 2 evicts non-global entries in ASID 2 only, keeping ASID 1.
        assert_eq!(tlb.evict_non_global_where(|&a| a == 2), 2);
        assert_eq!(tlb.probe(2, va_keep, LeafAccess::Read, 0), None);
        assert_eq!(
            tlb.probe(1, va_keep, LeafAccess::Read, 0),
            Some(Gpa(0x30_0000))
        );
    }

    /// The CPU has pieces of two large pages, and each flush is for one of them.
    #[test]
    fn a_flush_of_one_large_page_remembers_the_other() {
        for leaf_shift in [21, 30] {
            let mut tlb: PhysicalTlb<u16, u8, (), 4> = PhysicalTlb::default();
            // They have places of their own in the table.
            let pages = [1, 2].map(|page: u64| GuestVa::new((page << leaf_shift) + page * 0x5000));
            for va in pages {
                let _ = tlb.probe(1, va, LeafAccess::Read, 0);
                assert!(tlb.fill_with_leaf(
                    va,
                    LeafAccess::Read,
                    0,
                    Gpa(va.raw()),
                    (),
                    leaf_shift,
                    false
                ));
            }
            for va in pages {
                // Another piece of the same page.
                let beside = GuestVa::new(va.raw() + 0x3000);
                let gone = tlb.evict_va(beside, VaMatch::Low56, |_| true);
                assert_eq!(gone, 1, "it forgot a large page of 1 << {leaf_shift}");
                assert_eq!(tlb.probe(1, va, LeafAccess::Read, 0), None);
            }
        }
    }

    /// Pieces of one large page, in every place that they share. A flush names another piece.
    #[test]
    fn a_flush_of_a_large_page_reaches_every_place() {
        let mut tlb: PhysicalTlb<u16, u8, (), 4> = PhysicalTlb::default();
        let piece = |nth: usize| GuestVa::new((1 << 30) + ((nth * SETS) << 12) as u64);
        let accesses = [LeafAccess::Read, LeafAccess::Write, LeafAccess::Execute];
        for access in accesses {
            for va in (0..PLACES).map(piece) {
                assert_eq!(tlb.probe(1, va, access, 0), None);
                assert!(tlb.fill_with_leaf(va, access, 0, Gpa(va.raw()), (), 30, false));
            }
            // One more would throw out the first.
            for va in (0..PLACES).map(piece) {
                assert_eq!(tlb.probe(1, va, access, 0), Some(Gpa(va.raw())));
            }
        }
        let beside = GuestVa::new((1 << 30) + 0x5000);
        let gone = tlb.evict_va(beside, VaMatch::Low56, |_| true);
        assert_eq!(gone, PLACES * ACCESSES);
    }
    /// The same page again takes its own place, and no other page's.
    #[test]
    fn a_page_is_in_one_place_only() {
        let mut tlb: PhysicalTlb<u16, u8, (), 4> = PhysicalTlb::default();
        let page = |nth: usize| GuestVa::new((nth * SETS) as u64 * 4096);
        let _ = tlb.probe(1, page(0), LeafAccess::Read, 0);
        for nth in 0..PLACES {
            tlb.fill_with_attr(page(nth), LeafAccess::Read, 0, Gpa(0x1000), ());
        }
        for output in [Gpa(0x2000), Gpa(0x3000)] {
            tlb.fill_with_attr(page(1), LeafAccess::Read, 0, output, ());
            assert_eq!(tlb.probe(1, page(1), LeafAccess::Read, 0), Some(output));
        }
        assert_eq!(tlb.evict_va(page(1), VaMatch::Low56, |_| true), 1);
        for nth in [0, 2, 3] {
            assert!(tlb.probe(1, page(nth), LeafAccess::Read, 0).is_some());
        }
    }

    #[test]
    fn fill_with_leaf_validates_before_mutating() {
        let mut tlb: PhysicalTlb<u16, u8, (), 2> = PhysicalTlb::default();
        let va = GuestVa::new(0x1000);
        // Unprobed fill must refuse without creating an active slot.
        assert!(!tlb.fill_with_leaf(va, LeafAccess::Read, 0, Gpa(0x2000), (), 12, false));
        assert_eq!(tlb.occupied_regimes(), 0);

        let _ = tlb.probe(1, va, LeafAccess::Read, 0);
        assert!(tlb.fill_with_leaf(va, LeafAccess::Read, 0, Gpa(0x2000), (), 12, false));
        // Invalid leaf_shift and mismatched page offset must refuse and leave existing entry byte-identical.
        assert!(!tlb.fill_with_leaf(va, LeafAccess::Read, 0, Gpa(0x3000), (), 16, false));
        assert!(!tlb.fill_with_leaf(
            GuestVa::new(0x1004),
            LeafAccess::Read,
            0,
            Gpa(0x3000),
            (),
            12,
            false
        ));
        assert_eq!(
            tlb.probe_with_leaf(1, va, LeafAccess::Read, 0),
            Some((Gpa(0x2000), (), 12, false))
        );
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum MemAttr {
        Normal,
        Device,
    }

    #[test]
    fn physical_tlb_preserves_typed_attr_per_plane_and_invalidates_on_regime_or_mode_change() {
        // ARM-shaped regime: (ttbr0, tcr, sctlr, mair).
        let mut arm_tlb: PhysicalTlb<(u64, u64, u64, u64), u8, MemAttr> = PhysicalTlb::default();
        let arm_regime_a = (0x10_0000, 0x10, 0x1, 0x00_ff);
        let arm_regime_b = (0x10_0000, 0x10, 0x1, 0x00_00); // MAIR changed
        let normal_va = GuestVa::new(0x1_0037);
        let normal_pa = Gpa(0x8_0037);
        let device_va = GuestVa::new(0x1_1045);
        let device_pa = Gpa(0x9_0045);

        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_a, normal_va, LeafAccess::Read, 1),
            None
        );
        arm_tlb.fill_with_attr(normal_va, LeafAccess::Read, 1, normal_pa, MemAttr::Normal);
        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_a, device_va, LeafAccess::Write, 1),
            None
        );
        arm_tlb.fill_with_attr(device_va, LeafAccess::Write, 1, device_pa, MemAttr::Device);

        // Hits preserve exact offset and typed attribute on their own access plane.
        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_a, GuestVa::new(0x1_0abc), LeafAccess::Read, 1),
            Some((Gpa(0x8_0abc), MemAttr::Normal))
        );
        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_a, GuestVa::new(0x1_1def), LeafAccess::Write, 1),
            Some((Gpa(0x9_0def), MemAttr::Device))
        );
        // Plane isolation: Read fill never authorizes Write or Execute.
        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_a, normal_va, LeafAccess::Write, 1),
            None
        );
        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_a, normal_va, LeafAccess::Execute, 1),
            None
        );
        // Mode isolation: mismatched privilege/PAN mode misses cleanly.
        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_a, normal_va, LeafAccess::Read, 2),
            None
        );
        // Regime change (MSR MAIR_EL1) invalidates all cached pages and attributes.
        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_b, normal_va, LeafAccess::Read, 1),
            None
        );
        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_b, device_va, LeafAccess::Write, 1),
            None
        );

        // x86-shaped regime: (cr3, cr0, cr4, pat) exercising ISA-neutral generic PhysicalTlb.
        let mut x86_tlb: PhysicalTlb<(u64, u64, u64, u64), u8, MemAttr> = PhysicalTlb::default();
        let x86_regime_a = (0x20_0000, 0x8005_0033, 0x6f0, 0x0007_0406);
        let x86_regime_b = (0x20_0000, 0x8005_0033, 0x6f0, 0x0000_0000);
        assert_eq!(
            x86_tlb.probe_with_attr(x86_regime_a, device_va, LeafAccess::Read, 0),
            None
        );
        x86_tlb.fill_with_attr(device_va, LeafAccess::Read, 0, device_pa, MemAttr::Device);
        assert_eq!(
            x86_tlb.probe_with_attr(x86_regime_a, device_va, LeafAccess::Read, 0),
            Some((device_pa, MemAttr::Device))
        );
        assert_eq!(
            x86_tlb.probe_with_attr(x86_regime_b, device_va, LeafAccess::Read, 0),
            None
        );
    }
}
