//! Memory for objects smaller than a page, by size. Every pool takes from here, so one place can
//! check them all.
use crate::{NoMemory, Sys};
use carrick_sync::{At, Drain, HeapL, Law, Level, Locked, MaySleep};
use core::{alloc::Layout, ptr::NonNull};

/// 64, 128 and so on up to 4,096 bytes.
const SIZES: usize = 7;

pub(crate) struct Heap<S: Sys> {
    sizes: [Locked<OneSize, HeapL, S>; SIZES],
}
/// Pages cut into pieces of one size. A page stays here for as long as the machine runs.
struct OneSize {
    /// The first spare piece. Each is linked through its own memory.
    spare: Option<NonNull<Spare>>,
    spares: usize,
    used: usize,
    made: usize,
}
struct Spare {
    next: Option<NonNull<Spare>>,
}
// SAFETY: a spare piece belongs to nobody else, and the lock has the list.
unsafe impl Send for OneSize {}
impl Law for OneSize {
    /// Nothing waits for memory here.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Heap<S> {
    pub(crate) fn new() -> Heap<S> {
        Heap {
            sizes: core::array::from_fn(|_| Locked::new(OneSize { spare: None, spares: 0, used: 0, made: 0 })),
        }
    }
    /// `what` is at most a page, and aligned to at most its size.
    pub(crate) fn take<H: MaySleep>(&self, at: &mut At<'_, H>, what: Layout) -> Result<NonNull<()>, NoMemory> {
        todo!()
    }
    /// # Safety
    /// `piece` came from `take` with the same `what`, and nobody uses it any more.
    pub(crate) unsafe fn give(&self, at: &mut At<'_, Drain>, piece: NonNull<()>, what: Layout) {
        todo!()
    }
    /// Used plus spare equals made, for each size.
    pub(crate) fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        for size in &self.sizes {
            let adds_up = size.with(at, |s, _| s.used + s.spares == s.made);
            if !adds_up {
                return Err("CLEAN: a piece of the heap is neither used nor spare");
            }
        }
        Ok(())
    }
}
