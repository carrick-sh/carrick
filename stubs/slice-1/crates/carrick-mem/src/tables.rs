//! Page tables: a cache of the page maps. Only [`Tables`] writes an entry (PAGE).
use crate::{Array, Counted, NoMemory, PageRef, PageSlot, Space, Sys};
use carrick_arch::{Arch, Flush, Frame, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_sync::{At, Drain, Law, Level, MaySleep};
use carrick_wire::{Count, check, index, stop};
use core::marker::PhantomData;

pub(crate) struct Tables<S: Sys> {
    /// Every table under the root. They are freed only with the space.
    tables: PhantomData<Counted<S>>,
}
/// Zeroed frames for page tables, taken before the lock, because nothing under a spinlock can allocate.
/// What isn't used goes back at the next drain point.
pub(crate) struct Spare<S: Sys>(Array<Counted<S>, S>);
impl<S: Sys> Spare<S> {
    /// As many as mapping all of `range` can need: three levels below the root.
    pub(crate) fn for_all<H: MaySleep>(at: &mut At<'_, H>, range: VaRange) -> Result<Spare<S>, NoMemory> {
        let (start, last) = (range.start.get(), range.start.get() + (range.pages.0.max(1) as u64 - 1) * PAGE as u64);
        let most = [21, 30, 39].map(|bits| (last >> bits) - (start >> bits) + 1).iter().sum::<u64>();
        let mut all = Array::new();
        all.reserve(at, index(most))?;
        for _ in 0..most {
            check(all.push(S::memory().frames.take(at)?).is_ok(), "there was room for it");
        }
        Ok(Spare(all))
    }
    fn table(&mut self) -> Frame {
        todo!() // `must(self.0.pop(), "more page tables than were counted")`, and `Tables` keeps its count
    }
}
impl<S: Sys> Tables<S> {
    /// Absent to present. Never from one page to another.
    pub(crate) fn fill(&mut self, va: UserVa, page: &PageSlot<S>, to: Rights, spare: &mut Spare<S>) {
        todo!()
    }
    /// Gives entries other rights, or removes them. `out` notes every one that was there and changed, also
    /// if it only gained a right: a CPU may still have the old one, and would refuse what is allowed now.
    pub(crate) fn change(&mut self, r: VaRange, to: Option<Rights>, out: &mut Shootdown<'_, S>) {
        todo!()
    }
}
impl<S: Sys> Law for Tables<S> {
    /// Nothing waits for an entry.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Pages that have left the page tables. It owns them until every CPU has flushed. It has room for
/// [`Shootdown::ROOM`], so it needs no memory. Whoever removes more goes round again.
#[must_use = "a dropped `Shootdown` stops a checked build: call `release`"]
pub struct Shootdown<'s, S: Sys> {
    space: &'s Space<S>,
    /// Every entry that was there and changed is inside. `None`: there was none, so there's nothing to flush.
    range: Option<VaRange>,
    pages: [PageSlot<S>; ROOM],
    used: usize,
}
const ROOM: usize = 64;
impl<'s, S: Sys> Shootdown<'s, S> {
    pub(crate) fn new(space: &'s Space<S>) -> Shootdown<'s, S> {
        Shootdown { space, range: None, pages: [const { PageSlot::EMPTY }; ROOM], used: 0 }
    }
    /// Gives the page back if it's full.
    pub(crate) fn add(&mut self, page: PageRef<S>) -> Result<(), PageRef<S>> {
        match self.pages.get_mut(self.used) {
            Some(place) => {
                place.put(Some(page));
                self.used += 1;
                Ok(())
            }
            None => Err(page),
        }
    }
    /// Flushes, waits for every CPU, and then lets go of the pages. A drain point will do, because
    /// waiting for a flush gives up no CPU. A spinlock won't: everybody else would wait too.
    pub fn release<H: Level>(mut self, at: &mut At<'_, H>) {
        let _: At<'_, Drain> = at.lend(); // doesn't build while a spinlock is held
        self.finish();
    }
    fn finish(&mut self) {
        if let Some(range) = self.range.take() {
            S::count(Count::Flush);
            S::A::flush(self.space.root(), range).wait();
        }
        for page in self.pages.iter_mut().take(self.used) {
            drop(page.put(None));
        }
        self.used = 0;
    }
}
impl<S: Sys> Drop for Shootdown<'_, S> {
    /// Forgotten. The product finishes it here and now: a flush and a last count need no token, only a
    /// few microseconds that somebody may have to wait for.
    fn drop(&mut self) {
        if self.range.is_some() || self.used != 0 {
            if cfg!(debug_assertions) {
                stop("RANK: a `Shootdown` was dropped")
            }
            self.finish()
        }
    }
}
