//! Stage-1 page translations for a soft engine that serves guest physical
//! accesses through its memory provider. A hit grants no host pointer or
//! backing lifetime. The provider still checks and serves the physical access.

use alloc::{boxed::Box, vec};
use carrick_guest_arch::{Gpa, GuestVa};
use carrick_mmu_core::stage1::LeafAccess;

use crate::domains::{PAGE_BASE_MASK_4K, PAGE_OFFSET_MASK_4K};
use crate::tlb::{SOFT_TLB_ENTRIES, SoftTlb};

#[derive(Clone, Copy)]
struct Entry<Mode, Attr> {
    guest_page: GuestVa,
    physical_page: Gpa,
    mode: Mode,
    attr: Attr,
}

/// A 4 KiB, direct-mapped stage-1 cache for a single translation regime.
/// The caller supplies the whole regime identity, permission mode, and an
/// optional ISA-defined stage-1 memory attribute `Attr` (default `()`).
/// Separate access planes ensure a successful read cannot authorize a write
/// or a fetch.
///
/// Fields are private so external code cannot forge cached translations or
/// memory attributes:
///
/// ```compile_fail,E0451
/// use carrick_softmmu::physical_tlb::PhysicalTlb;
///
/// let _ = PhysicalTlb::<u64, u8, bool> {
///     regime: None,
///     entries: Box::new([]),
/// };
/// ```
pub struct PhysicalTlb<Regime, Mode, Attr = ()> {
    regime: Option<Regime>,
    entries: Box<[Option<Entry<Mode, Attr>>]>,
}

impl<Regime: Eq, Mode: Copy + Eq, Attr: Copy> Default for PhysicalTlb<Regime, Mode, Attr> {
    fn default() -> Self {
        Self {
            regime: None,
            entries: vec![None; SOFT_TLB_ENTRIES * LeafAccess::ALL.len()].into_boxed_slice(),
        }
    }
}

impl<Regime: Eq, Mode: Copy + Eq, Attr: Copy> PhysicalTlb<Regime, Mode, Attr> {
    fn index(va: GuestVa, access: LeafAccess) -> usize {
        let plane = match access {
            LeafAccess::Read => 0,
            LeafAccess::Write => 1,
            LeafAccess::Execute => 2,
        };
        plane * SOFT_TLB_ENTRIES + SoftTlb::index_for(va)
    }

    pub fn invalidate(&mut self) {
        self.entries.fill(None);
    }

    /// Install the regime for this access and probe its page, permission mode,
    /// and cached stage-1 memory attribute.
    pub fn probe_with_attr(
        &mut self,
        regime: Regime,
        va: GuestVa,
        access: LeafAccess,
        mode: Mode,
    ) -> Option<(Gpa, Attr)> {
        if self.regime.as_ref() != Some(&regime) {
            if self.regime.is_some() {
                self.invalidate();
            }
            self.regime = Some(regime);
        }
        let entry = self.entries[Self::index(va, access)]?;
        let guest_page = GuestVa::new(va.raw() & PAGE_BASE_MASK_4K);
        if entry.guest_page == guest_page && entry.mode == mode {
            Some((
                Gpa::new(entry.physical_page.raw() | (va.raw() & PAGE_OFFSET_MASK_4K)),
                entry.attr,
            ))
        } else {
            None
        }
    }

    /// Fill the regime installed by the preceding probe, after its walk
    /// succeeded for this permission mode, access plane, and stage-1 attribute.
    pub fn fill_with_attr(
        &mut self,
        va: GuestVa,
        access: LeafAccess,
        mode: Mode,
        output: Gpa,
        attr: Attr,
    ) {
        debug_assert_eq!(
            va.raw() & PAGE_OFFSET_MASK_4K,
            output.raw() & PAGE_OFFSET_MASK_4K
        );
        self.entries[Self::index(va, access)] = Some(Entry {
            guest_page: GuestVa::new(va.raw() & PAGE_BASE_MASK_4K),
            physical_page: Gpa::new(output.raw() & PAGE_BASE_MASK_4K),
            mode,
            attr,
        });
    }
}

impl<Regime: Eq, Mode: Copy + Eq> PhysicalTlb<Regime, Mode, ()> {
    /// Install the regime for this access and probe its page and permission.
    pub fn probe(
        &mut self,
        regime: Regime,
        va: GuestVa,
        access: LeafAccess,
        mode: Mode,
    ) -> Option<Gpa> {
        self.probe_with_attr(regime, va, access, mode)
            .map(|(pa, ())| pa)
    }

    /// Fill the regime installed by the preceding probe, after its walk
    /// succeeded for this permission mode and access plane.
    pub fn fill(&mut self, va: GuestVa, access: LeafAccess, mode: Mode, output: Gpa) {
        self.fill_with_attr(va, access, mode, output, ());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let normal_pa = Gpa::new(0x8_0037);
        let device_va = GuestVa::new(0x1_1045);
        let device_pa = Gpa::new(0x9_0045);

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
            Some((Gpa::new(0x8_0abc), MemAttr::Normal))
        );
        assert_eq!(
            arm_tlb.probe_with_attr(arm_regime_a, GuestVa::new(0x1_1def), LeafAccess::Write, 1),
            Some((Gpa::new(0x9_0def), MemAttr::Device))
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
