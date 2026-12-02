//! The one size rule for a linked ring image (#3336): its loaded span must
//! leave [`RING_IMAGE_MARGIN`] free below the capacity the layout reserves
//! for it.
//!
//! Shared, by `#[path]`, by the two image builders: `build.rs` here (the EL1
//! image against `EL1_IMAGE_SIZE`) and `carrick-vmm-kvm/cpl0_build.rs` (the
//! CPL0 image against its supervisor extent). The linker scripts' overlap
//! asserts stay the enforcement of the capacity itself; this rule fails the
//! build a margin earlier, so that no change lands an image that the next
//! change cannot grow. A failure is fixed by moving the region after the
//! image (a layout change, which also changes `EL1_ABI_LAYOUT_HASH`) or by
//! shrinking code by type, never by shaving bytes off one change.

/// Free bytes every linked ring image keeps below its capacity, under every
/// feature set it is built with.
pub const RING_IMAGE_MARGIN: u64 = 16 * 1024;

/// A linked image that fits its capacity with at least the margin free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageFit {
    pub loaded: u64,
    pub capacity: u64,
    pub headroom: u64,
}

/// Why a linked image does not fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageBudgetError {
    /// The image runs into the region that follows it.
    Overlaps { loaded: u64, capacity: u64 },
    /// The image fits, but with less than `margin` free.
    InsideMargin {
        loaded: u64,
        capacity: u64,
        headroom: u64,
        margin: u64,
    },
}

impl core::fmt::Display for ImageBudgetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Overlaps { loaded, capacity } => write!(
                f,
                "{loaded} bytes loaded overlap the {capacity}-byte image capacity by {} bytes",
                loaded.saturating_sub(capacity)
            ),
            Self::InsideMargin {
                loaded,
                capacity,
                headroom,
                margin,
            } => write!(
                f,
                "{loaded} bytes loaded / {capacity} bytes leave {headroom} bytes headroom, \
                 inside the {margin}-byte margin (#3336): move the region after the image \
                 or shrink code by type, never shave one change"
            ),
        }
    }
}

/// Check one linked image's loaded span against its capacity and `margin`.
pub fn fit(loaded: u64, capacity: u64, margin: u64) -> Result<ImageFit, ImageBudgetError> {
    let Some(headroom) = capacity.checked_sub(loaded) else {
        return Err(ImageBudgetError::Overlaps { loaded, capacity });
    };
    if headroom < margin {
        return Err(ImageBudgetError::InsideMargin {
            loaded,
            capacity,
            headroom,
            margin,
        });
    }
    Ok(ImageFit {
        loaded,
        capacity,
        headroom,
    })
}

/// Compact by-type symbol census parsed from `llvm-objdump --syms --demangle`
/// so ring-image growth drivers stay visible in ordinary CI build logs (#3405).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub struct SymbolCensus {
    pub total_bytes: u64,
    pub symbol_count: usize,
    pub btree_bytes: u64,
    pub btree_count: usize,
    pub drop_in_place_bytes: u64,
    pub drop_in_place_count: usize,
    pub fmt_bytes: u64,
    pub fmt_count: usize,
}

/// Parse the `SYMBOL TABLE:` section emitted by `llvm-objdump --syms --demangle`.
/// Deduplicates identical `(section, addr, size)` entries so aliased symbols at
/// the same address are counted once.
#[allow(dead_code)]
pub fn parse_objdump_symbol_census(objdump_output: &str) -> SymbolCensus {
    let mut census = SymbolCensus::default();
    let mut seen = std::collections::BTreeSet::<(&str, u64, u64)>::new();
    let mut in_table = false;
    for line in objdump_output.lines() {
        let trimmed = line.trim();
        if trimmed == "SYMBOL TABLE:" {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if trimmed.is_empty() {
            break;
        }
        // Format: `<addr> <flags> <section>\t<size_hex> <name>`
        let Some((lhs, rhs)) = line.split_once('\t') else {
            continue;
        };
        let mut lhs_parts = lhs.split_whitespace();
        let Some(addr_hex) = lhs_parts.next() else {
            continue;
        };
        let Some(section) = lhs_parts.next_back() else {
            continue;
        };
        let Ok(addr) = u64::from_str_radix(addr_hex, 16) else {
            continue;
        };
        let mut parts = rhs.trim_start().splitn(2, char::is_whitespace);
        let Some(size_hex) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next().map(str::trim_start).filter(|n| !n.is_empty()) else {
            continue;
        };
        let Ok(size) = u64::from_str_radix(size_hex, 16) else {
            continue;
        };
        if size == 0 || !seen.insert((section, addr, size)) {
            continue;
        }
        census.total_bytes += size;
        census.symbol_count += 1;
        if name.contains("btree::")
            || name.contains("..btree..")
            || name.contains("BTreeMap")
            || name.contains("BTreeSet")
        {
            census.btree_bytes += size;
            census.btree_count += 1;
        }
        if name.contains("drop_in_place") {
            census.drop_in_place_bytes += size;
            census.drop_in_place_count += 1;
        }
        if name.contains("fmt::")
            || name.contains("..fmt..")
            || name.contains("Debug>")
            || name.contains("Debug$GT$")
        {
            census.fmt_bytes += size;
            census.fmt_count += 1;
        }
    }
    census
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPACITY: u64 = 2 * 1024 * 1024;

    #[test]
    fn an_image_exactly_at_the_margin_fits() {
        assert_eq!(
            fit(CAPACITY - RING_IMAGE_MARGIN, CAPACITY, RING_IMAGE_MARGIN),
            Ok(ImageFit {
                loaded: CAPACITY - RING_IMAGE_MARGIN,
                capacity: CAPACITY,
                headroom: RING_IMAGE_MARGIN,
            })
        );
    }

    #[test]
    fn an_image_one_byte_inside_the_margin_fails() {
        assert_eq!(
            fit(
                CAPACITY - RING_IMAGE_MARGIN + 1,
                CAPACITY,
                RING_IMAGE_MARGIN
            ),
            Err(ImageBudgetError::InsideMargin {
                loaded: CAPACITY - RING_IMAGE_MARGIN + 1,
                capacity: CAPACITY,
                headroom: RING_IMAGE_MARGIN - 1,
                margin: RING_IMAGE_MARGIN,
            })
        );
    }

    #[test]
    fn an_image_at_capacity_is_inside_the_margin_and_past_it_overlaps() {
        assert_eq!(
            fit(CAPACITY, CAPACITY, RING_IMAGE_MARGIN),
            Err(ImageBudgetError::InsideMargin {
                loaded: CAPACITY,
                capacity: CAPACITY,
                headroom: 0,
                margin: RING_IMAGE_MARGIN,
            })
        );
        assert_eq!(
            fit(CAPACITY + 1, CAPACITY, RING_IMAGE_MARGIN),
            Err(ImageBudgetError::Overlaps {
                loaded: CAPACITY + 1,
                capacity: CAPACITY,
            })
        );
    }

    #[test]
    fn the_margin_is_sixteen_kib() {
        assert_eq!(RING_IMAGE_MARGIN, 16_384);
    }

    #[test]
    fn symbol_census_parses_objdump_symbol_table() {
        let sample = "\
carrick-el1: file format elf64-littleaarch64

SYMBOL TABLE:
0000002d04000020 l     F .text\t0000000000000100 alloc::collections::btree::map::BTreeMap<K,V>::insert
0000002d04000020 g     F .text\t0000000000000100 aliased_insert_at_same_addr
0000002d04000120 l     F .text\t0000000000000080 core::ptr::drop_in_place$LT$alloc..collections..btree..map..Iter$GT$
0000002d040001a0 l     F .text\t0000000000000040 _$LT$u32$u20$as$u20$core..fmt..Debug$GT$::fmt
0000002d040001e0 g       .text\t0000000000000000 _image_end

Disassembly of section .text:
";
        assert_eq!(
            parse_objdump_symbol_census(sample),
            SymbolCensus {
                total_bytes: 0x100 + 0x80 + 0x40,
                symbol_count: 3,
                btree_bytes: 0x100 + 0x80,
                btree_count: 2,
                drop_in_place_bytes: 0x80,
                drop_in_place_count: 1,
                fmt_bytes: 0x40,
                fmt_count: 1,
            }
        );
    }
}
