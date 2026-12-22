//! The neutral table hygiene over [`ForkFrameVenue`], driven through a
//! buffer-backed venue double (`cfg(test)` only). The carrier venues are
//! witnessed in their own crates (`CarrierVmLedger` in `carrick-aarch64`).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use super::*;
use core::cell::UnsafeCell;

const BASE: u64 = 0x8_0000_0000;
/// The kernel VA of the buffer as retained metadata: a lifecycle loan's page
/// and controls fit in it at the ARM default offsets.
const META: u64 = carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE + 0x4000;
const FRAMES: usize = 4;
const BYTES: usize = FRAMES * TABLE_FRAME_BYTES;

#[repr(C, align(4096))]
struct Frames(UnsafeCell<[u8; BYTES]>);

/// Guest-physical `BASE..BASE + BYTES` over one aligned host buffer, with
/// some frames refused as if no retained mapping covered them.
struct BufferVenue {
    frames: Box<Frames>,
    holes: Vec<u64>,
    /// Whether the buffer also answers as retained metadata at `META`.
    metadata: bool,
}

impl BufferVenue {
    fn new() -> Self {
        Self {
            frames: Box::new(Frames(UnsafeCell::new([0; BYTES]))),
            holes: Vec::new(),
            metadata: true,
        }
    }
    fn base(&self) -> *mut u8 {
        self.frames.0.get().cast::<u8>()
    }
    fn fill(&self, value: u8) {
        // SAFETY: single-threaded tests; the buffer is the venue's own.
        unsafe { self.base().write_bytes(value, BYTES) }
    }
    fn set(&self, index: usize, offset: usize, value: u8) {
        assert!(offset < TABLE_FRAME_BYTES);
        // SAFETY: in bounds of the venue's own buffer.
        unsafe {
            self.base()
                .add(index * TABLE_FRAME_BYTES + offset)
                .write(value)
        }
    }
    fn frame_is(&self, index: usize, value: u8) -> bool {
        // SAFETY: in bounds of the venue's own buffer; no writer is live.
        let frame = unsafe {
            core::slice::from_raw_parts(
                self.base().add(index * TABLE_FRAME_BYTES),
                TABLE_FRAME_BYTES,
            )
        };
        frame.iter().all(|byte| *byte == value)
    }
}

// SAFETY: every answered span lies inside the boxed buffer the venue owns.
unsafe impl ForkFrameVenue for BufferVenue {
    fn frame_host(&self, frame: FrameGpa, len: usize) -> Option<NonNull<u8>> {
        let offset = usize::try_from(frame.raw().checked_sub(BASE)?).ok()?;
        if offset.checked_add(len)? > BYTES || self.holes.contains(&(frame.raw() & !0xfff)) {
            return None;
        }
        NonNull::new(self.base().wrapping_add(offset))
    }
    fn retained_metadata(
        &self,
        address: KernelVa,
        len: usize,
    ) -> Option<(NonNull<u8>, u64, usize)> {
        // The whole buffer is one retained metadata mapping at `META`.
        let offset = address.raw().checked_sub(META)?;
        if !self.metadata || offset.checked_add(len as u64)? > BYTES as u64 {
            return None;
        }
        Some((NonNull::new(self.base())?, META, BYTES))
    }
}

fn table(index: usize) -> RootGpa {
    RootGpa::page_aligned(FrameGpa::new(BASE + (index * TABLE_FRAME_BYTES) as u64)).unwrap()
}

#[test]
fn clear_tables_resolves_every_frame_before_clearing_any() {
    let mut venue = BufferVenue::new();
    venue.fill(0xa5);
    venue.holes.push(table(1).address().raw());

    // SAFETY: the double's frames are quarantined test storage.
    assert!(!unsafe { clear_tables(&venue, &[table(0), table(1)]) });
    assert!(
        venue.frame_is(0, 0xa5),
        "a frame was cleared although another in the batch was unresolved"
    );

    venue.holes.clear();
    // SAFETY: as above.
    assert!(unsafe { clear_tables(&venue, &[table(0), table(1)]) });
    assert!(venue.frame_is(0, 0));
    assert!(venue.frame_is(1, 0));
    assert!(
        venue.frame_is(2, 0xa5),
        "a frame outside the batch was cleared"
    );
}

#[test]
fn tables_clean_reads_every_byte_of_every_resolved_frame() {
    let mut venue = BufferVenue::new();
    // SAFETY (every call below): the test buffer's frames are read-write,
    // live for the whole test, and nothing else touches them.
    assert!(unsafe { tables_clean(&venue, &[table(0), table(1)]) });

    // The last byte of the last listed frame, high bit set.
    venue.set(1, TABLE_FRAME_BYTES - 1, 0x80);
    assert!(!unsafe { tables_clean(&venue, &[table(0), table(1)]) });
    assert!(unsafe { tables_clean(&venue, &[table(0)]) });

    venue.set(1, TABLE_FRAME_BYTES - 1, 0);
    venue.holes.push(table(1).address().raw());
    assert!(
        !unsafe { tables_clean(&venue, &[table(0), table(1)]) },
        "an unresolved frame was taken for a clean one"
    );
}

#[test]
fn physical_ptr_answers_only_a_complete_aligned_object() {
    let venue = BufferVenue::new();

    assert_eq!(
        physical_ptr::<u64>(&venue, FrameGpa::new(BASE + 8)),
        Ok(venue.base().wrapping_add(8).cast::<u64>())
    );
    assert_eq!(
        physical_ptr::<u64>(&venue, FrameGpa::new(BASE + 4)),
        Err(ForkStockServiceError::MemoryAccessFailed),
        "a misaligned object was answered"
    );
    // A 16-byte object whose last 8 bytes fall past the venue's span.
    assert_eq!(
        physical_ptr::<[u8; 16]>(&venue, FrameGpa::new(BASE + BYTES as u64 - 8)),
        Err(ForkStockServiceError::MemoryAccessFailed),
        "an object running past the retained span was answered"
    );
    assert_eq!(
        physical_ptr::<u64>(&venue, FrameGpa::new(BASE - 8)),
        Err(ForkStockServiceError::MemoryAccessFailed)
    );
}

#[test]
fn lifecycle_window_answers_only_a_well_formed_loan_inside_retained_metadata() {
    let mut venue = BufferVenue::new();
    let life = ForkLifecycleLoan::ARM_DEFAULT;
    assert_eq!(life.page.raw(), META);

    // SAFETY (every call below): the test buffer is read-write, outlives
    // every window, and nothing else touches it.
    let window =
        unsafe { lifecycle_window(&venue, life) }.expect("a well-formed loan in retained metadata");
    assert!(window.is_zero(life));
    // A byte of the loan's page, then a byte of its first control slot.
    venue.set(0, 0x18, 0x6d);
    assert!(!window.is_zero(life));
    assert!(window.clear(life).is_cleared());
    let controls = usize::try_from(life.controls.raw() - META).unwrap();
    venue.set(
        controls / TABLE_FRAME_BYTES,
        controls % TABLE_FRAME_BYTES,
        0xd6,
    );
    assert!(!window.is_zero(life));
    assert!(window.clear(life).is_cleared());
    assert!(window.is_zero(life));

    // A loan whose page is not 16 KiB aligned, though the mapping covers it.
    let skewed = ForkLifecycleLoan {
        page: KernelVa::new(life.page.raw() + 0x1000),
        controls: life.controls,
    };
    assert!(
        unsafe { lifecycle_window(&venue, skewed) }.is_none(),
        "a malformed loan was answered"
    );

    venue.metadata = false;
    assert!(
        unsafe { lifecycle_window(&venue, life) }.is_none(),
        "a loan outside retained metadata was answered"
    );
}
