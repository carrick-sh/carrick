//! The CPL0 build of a native exec successor (#2235): boot's editor over
//! the reserved stock tables and inventory data grants, reading the
//! carrier's staged build extent and writing the successor's unpublished
//! frames one page at a time through the predecessor's exact-MM copy
//! window. No other supervisor alias names either frame; every leaf is
//! restored and drained before the window call returns.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use crate::entry::InitialWords;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use carrick_core_abi::service::ExecBuildSource;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use carrick_el1::isa::x86::initial_mm::{InitialMmError, InitialMmImage};
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use carrick_el1::isa::x86_exec_build::ExecBuildPlan;
use carrick_el1::isa::x86_exec_build::{ExecBuildWindow, WindowRefused};
use carrick_guest_arch::{FrameGpa, RootGpa};
use carrick_mmu_core::x86::copy_window::with_copy_window_frames;
use carrick_mmu_core::x86::descriptor_txn::{DescriptorOutcome, LiveDescriptorWords};
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use core::num::NonZeroU64;

const PAGE: usize = 4096;

#[cold]
#[inline(never)]
fn fatal_window_restore() -> ! {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        carrick_el1::isa::x86::fatal_entry_binding()
    }
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    {
        #[allow(clippy::panic)]
        {
            panic!("x86 exec copy-window restore indeterminate")
        }
    }
}

/// The predecessor's live copy window, through its authenticated live
/// context (its drains are this CPU's exact invalidations).
struct CopyWindow<'w, W: LiveDescriptorWords + ?Sized> {
    words: &'w W,
    root: RootGpa,
}

impl<W: LiveDescriptorWords + ?Sized> CopyWindow<'_, W> {
    fn map<R>(
        &self,
        source: Option<FrameGpa>,
        destination: Option<FrameGpa>,
        effect: impl FnOnce(u64, u64) -> R,
    ) -> Result<R, WindowRefused> {
        match carrick_el1::cow::with_x86_copy_window_lock(|| {
            with_copy_window_frames(self.words, self.root, source, destination, effect)
        }) {
            Ok(result) => Ok(result),
            Err(DescriptorOutcome::Refused(_)) => Err(WindowRefused),
            // A leaf the window could not restore names a frame no owner
            // tracks: stop the carrier, as boot does for its editor.
            Err(_) => fatal_window_restore(),
        }
    }
}

impl<W: LiveDescriptorWords + ?Sized> ExecBuildWindow for CopyWindow<'_, W> {
    fn read(&mut self, page: FrameGpa, offset: usize, out: &mut [u8]) -> Result<(), WindowRefused> {
        if offset.checked_add(out.len()).is_none_or(|end| end > PAGE) {
            return Err(WindowRefused);
        }
        self.map(Some(page), None, |source, _| {
            // SAFETY: the read-only leaf maps exactly `page` until restored
            // after this closure; the span lies inside it.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (source as usize + offset) as *const u8,
                    out.as_mut_ptr(),
                    out.len(),
                );
            }
        })
    }

    fn write(&mut self, page: FrameGpa, offset: usize, bytes: &[u8]) -> Result<(), WindowRefused> {
        if offset.checked_add(bytes.len()).is_none_or(|end| end > PAGE) {
            return Err(WindowRefused);
        }
        self.map(None, Some(page), |_, destination| {
            // SAFETY: the writable leaf maps exactly `page`, a frame no
            // published descriptor names yet; the span lies inside it.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    (destination as usize + offset) as *mut u8,
                    bytes.len(),
                );
            }
        })
    }

    fn copy(
        &mut self,
        source: FrameGpa,
        source_offset: usize,
        destination: FrameGpa,
        destination_offset: usize,
        len: usize,
    ) -> Result<(), WindowRefused> {
        if source == destination
            || source_offset.checked_add(len).is_none_or(|end| end > PAGE)
            || destination_offset
                .checked_add(len)
                .is_none_or(|end| end > PAGE)
        {
            return Err(WindowRefused);
        }
        self.map(Some(source), Some(destination), |from, to| {
            // SAFETY: both leaves map exactly their frames until restored;
            // the frames are distinct and both spans lie inside them.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (from as usize + source_offset) as *const u8,
                    (to as usize + destination_offset) as *mut u8,
                    len,
                );
            }
        })
    }
}

/// Build the sealed successor `mm` at `generation` from the staged extent
/// `source`, on this CPU, while the predecessor `predecessor_mm` is its live
/// address space. Returns the unpublished image; its publications and
/// results are already written back to the extent for the adoption crossing.
///
/// # Safety
/// As for [`crate::initial_boot::build_x86_successor`]: the caller owns the
/// closed, unadmitted successor and the reserved grants the extent names
/// until the successor is adopted or its preparation is cancelled.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub unsafe fn build_exec_successor(
    predecessor_mm: carrick_el1_abi::ReservationMm,
    source: ExecBuildSource,
    mm: NonZeroU64,
    generation: NonZeroU64,
) -> Result<InitialMmImage, InitialMmError> {
    // `live_words` admits only the context authenticated against this
    // CPU's live root; that root is the predecessor's.
    let words =
        crate::table_span::live_words(predecessor_mm).ok_or(InitialMmError::DescriptorRefused)?;
    let predecessor = words.context.ok_or(InitialMmError::DescriptorRefused)?.root;
    let mut window = CopyWindow::<InitialWords> {
        words: &words,
        root: predecessor,
    };
    let plan = ExecBuildPlan::decode(&mut window, source, mm, generation)?;
    plan.build(&mut window, |frames, spec| {
        // SAFETY: forwarded from this function's contract; `predecessor` is
        // the authenticated live root `live_words` admitted.
        unsafe {
            crate::initial_boot::build_x86_successor(frames, predecessor, mm, generation, spec)
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
    use carrick_mmu_core::x86::descriptor_txn::{NX, PRESENT, WRITE};
    use std::collections::BTreeMap;
    use std::sync::{Barrier, Mutex};

    struct SyncWords {
        image: Mutex<BTreeMap<u64, u64>>,
    }

    impl LiveDescriptorWords for SyncWords {
        fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
            Ok(self.image.lock().unwrap().get(&pa).copied().unwrap_or(0))
        }
        fn compare_exchange(&self, pa: u64, old: u64, new: u64) -> Result<bool, DescriptorRefusal> {
            let mut image = self.image.lock().unwrap();
            if image.get(&pa).copied().unwrap_or(0) != old {
                return Ok(false);
            }
            image.insert(pa, new);
            Ok(true)
        }
        fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
            self.image.lock().unwrap().insert(pa, value);
            Ok(())
        }
        fn publish_barrier(&self) {}
        fn invalidate_range(&self, _va: u64, _len: u64) {}
    }

    /// #3799 / #3860: production `CopyWindow::map` in `exec_build.rs` must
    /// serialize concurrent exec builds (vfork child exec racing lender exec on
    /// one shared MM) and concurrent COW copy-window users on the same root.
    /// Removing the lock wrapper at `exec_build.rs` turns contention into
    /// `Err(WindowRefused)`.
    #[test]
    fn copy_window_map_serializes_concurrent_exec_builds() {
        const ROOT: u64 = 0x10_0000;
        const SOURCE_A: u64 = 0x20_0000;
        const SOURCE_B: u64 = 0x20_1000;
        const DEST_A: u64 = 0x20_2000;
        const DEST_B: u64 = 0x20_3000;

        let flags = PRESENT | WRITE | NX | (1 << 5);
        let words = SyncWords {
            image: Mutex::new(BTreeMap::from([
                (ROOT + 508 * 8, (ROOT + 4096) | flags),
                (ROOT + 4096, (ROOT + 8192) | flags),
                (ROOT + 8192, (ROOT + 12288) | flags),
            ])),
        };
        let root = RootGpa::page_aligned(FrameGpa::new(ROOT)).unwrap();
        let window_a = CopyWindow {
            words: &words,
            root,
        };
        let window_b = CopyWindow {
            words: &words,
            root,
        };
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            let exec_a = scope.spawn(|| {
                start.wait();
                for _ in 0..200 {
                    let res = window_a.map(
                        Some(FrameGpa::new(SOURCE_A)),
                        Some(FrameGpa::new(DEST_A)),
                        |_, _| std::thread::yield_now(),
                    );
                    assert_eq!(
                        res,
                        Ok(()),
                        "exec_build CopyWindow::map must never contend on COW_COPY_WINDOW_BASE"
                    );
                }
            });
            let exec_b = scope.spawn(|| {
                start.wait();
                for _ in 0..200 {
                    let res = window_b.map(
                        Some(FrameGpa::new(SOURCE_B)),
                        Some(FrameGpa::new(DEST_B)),
                        |_, _| std::thread::yield_now(),
                    );
                    assert_eq!(
                        res,
                        Ok(()),
                        "concurrent exec_build CopyWindow::map must never contend"
                    );
                }
            });
            exec_a.join().unwrap();
            exec_b.join().unwrap();
        });
    }
}
