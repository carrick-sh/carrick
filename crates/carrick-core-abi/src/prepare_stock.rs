//! Bounded physical working-table storage in the retained CPL0 root arena.
//! This licenses supervisor descriptor storage, not an MM or guest mapping.
use carrick_guest_arch::{FrameGpa, GuestLen};
use core::num::NonZeroUsize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct X86PrepareTableSpan {
    start: FrameGpa,
    end: FrameGpa,
}
impl X86PrepareTableSpan {
    /// Each physical lane can stop with one owner-selected Prepare window.
    /// A page-aligned target window may intersect two tables at each lower
    /// x86 level; capacity follows the canonical owner window bound. The
    /// lane count is the image's CPU capacity
    /// ([`crate::CPL0_IMAGE_CPU_CAPACITY`]), never a caller's argument: the
    /// host and the image size this suffix from one constant, so neither can
    /// license a span the other does not (#3690).
    pub fn working_bytes() -> Option<GuestLen> {
        let physical_lanes = NonZeroUsize::new(crate::CPL0_IMAGE_CPU_CAPACITY)?;
        let maximum = crate::EL1_FRAME_GRANT_TARGET_SIZE;
        if maximum < 4096 || !maximum.is_multiple_of(4096) {
            return None;
        }
        let per_lane = [1_u64 << 21, 1_u64 << 30, 1_u64 << 39]
            .into_iter()
            .try_fold(0_u64, |count, coverage| {
                count.checked_add((maximum - 4096).div_ceil(coverage) + 1)
            })?;
        if per_lane > carrick_mmu_core::aarch64::descriptor_txn::MAX_TABLE_GRANTS as u64 {
            return None;
        }
        let bytes = per_lane
            .checked_mul(u64::try_from(physical_lanes.get()).ok()?)?
            .checked_mul(4096)?;
        Some(GuestLen::new(bytes))
    }
    /// `occupied_end` includes every actual serialized record and initial
    /// frame grant; the retained physical owner must separately prove zero
    /// bytes and backing custody before issuing loans from this suffix.
    fn derive(extent_bytes: GuestLen, occupied_end: FrameGpa) -> Option<Self> {
        let base = crate::X86_CPL0_INITIAL_EXTENT_GPA;
        let bytes = extent_bytes.raw();
        if bytes == 0
            || bytes > crate::X86_CPL0_INITIAL_EXTENT_MAX_SIZE
            || !bytes.is_multiple_of(4096)
            || !occupied_end.raw().is_multiple_of(4096)
            || occupied_end.raw() < base
        {
            return None;
        }
        let end = base.checked_add(bytes)?;
        let start = end.checked_sub(Self::working_bytes()?.raw())?;
        if start < base || occupied_end.raw() > start {
            return None;
        }
        Some(Self {
            start: FrameGpa::new(start),
            end: FrameGpa::new(end),
        })
    }
    pub const fn start(self) -> FrameGpa {
        self.start
    }
    pub const fn end(self) -> FrameGpa {
        self.end
    }
    pub const fn len(self) -> GuestLen {
        GuestLen::new(self.end.raw() - self.start.raw())
    }
    pub const fn is_empty(self) -> bool {
        false
    }
    pub fn page_count(self) -> usize {
        (self.len().raw() / 4096) as usize
    }
    pub fn contains_word(self, address: FrameGpa) -> bool {
        address.raw().is_multiple_of(8)
            && address.raw() >= self.start.raw()
            && address
                .raw()
                .checked_add(8)
                .is_some_and(|end| end <= self.end.raw())
    }
}

/// The initial extent's never-issued page-table reserve: every page from the
/// end of the occupied boot records and grants up to the Prepare working
/// suffix. Linux takes page tables from ordinary memory, so a process's
/// tables follow its address space, never the size of the image that
/// started the carrier (#3017). The host's fork stock draws table pages from
/// here on demand, and the CPL0 editor licenses these pages as tables. Both
/// derive the span from the same boot values through this one function, so
/// neither side can issue or admit a page the other does not.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct X86TableReserve {
    start: FrameGpa,
    end: FrameGpa,
}
impl X86TableReserve {
    /// The extent-table license protocol, a boot ABI fact: 2 licenses this
    /// reserve as page-table storage beside the Prepare working suffix (1
    /// licensed the suffix alone). An image on 1 refuses a reserve-backed
    /// table that a host on 2 issues.
    pub const LICENSE_PROTOCOL: u64 = 2;
    /// `occupied_end` is the page-aligned end of the boot records and grants;
    /// `working` is the suffix [`X86PrepareTableSpan::derive`] placed after
    /// it in the same extent. The reserve may be empty.
    fn derive(occupied_end: FrameGpa, working: X86PrepareTableSpan) -> Option<Self> {
        let start = occupied_end.raw();
        if !start.is_multiple_of(4096)
            || start < crate::X86_CPL0_INITIAL_EXTENT_GPA
            || start > working.start().raw()
        {
            return None;
        }
        Some(Self {
            start: occupied_end,
            end: working.start(),
        })
    }
    pub const fn start(self) -> FrameGpa {
        self.start
    }
    pub const fn end(self) -> FrameGpa {
        self.end
    }
    pub fn page_count(self) -> usize {
        ((self.end.raw() - self.start.raw()) / 4096) as usize
    }
    pub fn contains_word(self, address: FrameGpa) -> bool {
        address.raw().is_multiple_of(8)
            && address.raw() >= self.start.raw()
            && address
                .raw()
                .checked_add(8)
                .is_some_and(|end| end <= self.end.raw())
    }
}

/// Every page-table span boot licenses in the initial extent besides its own
/// grants: the Prepare working suffix and the never-issued reserve before it.
/// The host (which issues fork stock and Prepare loans from these spans) and
/// the CPL0 image (which admits their words as tables) both obtain them only
/// here, from the same two boot values, so the two sides cannot disagree on
/// a bound. The suffix holds [`crate::CPL0_IMAGE_CPU_CAPACITY`] lanes; an
/// extent with room for fewer is refused on both sides.
///
/// The parts are derived together and cannot be built or passed apart:
///
/// ```compile_fail,E0061
/// use carrick_core_abi::X86ExtentTableLicense;
/// use carrick_guest_arch::{FrameGpa, GuestLen};
/// let lanes = core::num::NonZeroUsize::new(2).unwrap();
/// let _ = X86ExtentTableLicense::derive(GuestLen::new(0x20_0000), FrameGpa::new(0), lanes);
/// ```
///
/// ```compile_fail,E0624
/// use carrick_core_abi::X86PrepareTableSpan;
/// use carrick_guest_arch::{FrameGpa, GuestLen};
/// let _ = X86PrepareTableSpan::derive(GuestLen::new(0x20_0000), FrameGpa::new(0));
/// ```
///
/// ```compile_fail,E0451
/// use carrick_core_abi::{X86ExtentTableLicense, X86PrepareTableSpan, X86TableReserve};
/// fn forge(working: X86PrepareTableSpan, reserve: X86TableReserve) -> X86ExtentTableLicense {
///     X86ExtentTableLicense { working, reserve }
/// }
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct X86ExtentTableLicense {
    working: X86PrepareTableSpan,
    reserve: X86TableReserve,
}
impl X86ExtentTableLicense {
    /// `extent_bytes` is the initial extent's size and `occupied_end` the
    /// page-aligned absolute end of its boot records and grants.
    pub fn derive(extent_bytes: GuestLen, occupied_end: FrameGpa) -> Option<Self> {
        let working = X86PrepareTableSpan::derive(extent_bytes, occupied_end)?;
        let reserve = X86TableReserve::derive(occupied_end, working)?;
        Some(Self { working, reserve })
    }
    pub const fn working(self) -> X86PrepareTableSpan {
        self.working
    }
    pub const fn reserve(self) -> X86TableReserve {
        self.reserve
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    /// Six tables per lane (one per lower level, two windows each where a
    /// window may straddle), one lane per CPU the image holds.
    const LANE_PAGES: u64 = 6;
    const WORKING: u64 = LANE_PAGES * crate::CPL0_IMAGE_CPU_CAPACITY as u64 * 4096;

    #[test]
    fn working_table_aperture_preserves_disjoint_word_custody() {
        let base = crate::X86_CPL0_INITIAL_EXTENT_GPA;
        assert_eq!(crate::CPL0_IMAGE_CPU_CAPACITY, 8);
        assert_eq!(
            X86PrepareTableSpan::working_bytes(),
            Some(GuestLen::new(0x30000))
        );
        let extent = 0x10000 + 0x8000 + WORKING;
        let license =
            X86ExtentTableLicense::derive(GuestLen::new(extent), FrameGpa::new(base + 0x10000))
                .unwrap();
        let expected = license.working();
        assert_eq!(
            (expected.start(), expected.end()),
            (FrameGpa::new(base + 0x18000), FrameGpa::new(base + 0x48000))
        );
        assert!(expected.contains_word(expected.start()));
        assert!(expected.contains_word(FrameGpa::new(expected.end().raw() - 8)));
        for address in [
            base + 0x8000,
            base + 0x10000,
            base + 0x17ff8,
            base + 0x18001,
            base + 0x48000,
        ] {
            assert!(!expected.contains_word(FrameGpa::new(address)));
        }
        let reserve = license.reserve();
        assert_eq!(
            (reserve.start(), reserve.end(), reserve.page_count()),
            (FrameGpa::new(base + 0x10000), expected.start(), 8)
        );
        assert!(reserve.contains_word(FrameGpa::new(base + 0x17ff8)));
        assert!(!reserve.contains_word(FrameGpa::new(base + 0x18000)));
        assert!(!reserve.contains_word(FrameGpa::new(base + 0xfff8)));
        assert_eq!(
            X86ExtentTableLicense::derive(GuestLen::new(extent), expected.start())
                .map(|license| license.reserve().page_count()),
            Some(0)
        );
        for (extent, occupied) in [
            (extent, base + 0x19000),
            (extent, base + 0x10001),
            (extent, base - 4096),
            (extent + 1, base + 0x10000),
        ] {
            assert!(
                X86ExtentTableLicense::derive(GuestLen::new(extent), FrameGpa::new(occupied))
                    .is_none()
            );
        }
    }

    /// #3690 P0-2: an extent with room past its records for only two lanes'
    /// working tables (the pre-#3680 capacity) is refused, and one with room
    /// for exactly the image's capacity is admitted with an empty reserve.
    #[test]
    fn an_extent_sized_for_two_lanes_is_refused() {
        let base = crate::X86_CPL0_INITIAL_EXTENT_GPA;
        let occupied = FrameGpa::new(base + 0x10000);
        let two_lanes = 0x10000 + LANE_PAGES * 2 * 4096;
        assert!(X86ExtentTableLicense::derive(GuestLen::new(two_lanes), occupied).is_none());
        let one_short = 0x10000 + WORKING - 4096;
        assert!(X86ExtentTableLicense::derive(GuestLen::new(one_short), occupied).is_none());
        let exact = X86ExtentTableLicense::derive(GuestLen::new(0x10000 + WORKING), occupied)
            .expect("an extent with every lane's working tables");
        assert_eq!(exact.working().len(), GuestLen::new(WORKING));
        assert_eq!(exact.reserve().page_count(), 0);
    }
}
