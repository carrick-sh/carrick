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
}
