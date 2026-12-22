//! Page tables: a cache of the page maps. Only [`Tables`] writes an entry (PAGE).
use crate::{Counted, PageRef, PageSlot, Space, Sys};
use carrick_arch::{Arch, Flush, Pages, Rights, UserVa, VaRange};
use carrick_sync::{At, Drain, Law, Level};
use carrick_wire::{Count, stop};
use core::marker::PhantomData;

pub(crate) struct Tables<S: Sys> {
    /// Every table under the root. They are freed only with the space.
    tables: PhantomData<Counted<S>>,
}
impl<S: Sys> Tables<S> {
    /// Absent to present, or more rights for the same page. Never from one page to another.
    pub(crate) fn fill(&mut self, va: UserVa, page: &PageSlot<S>, to: Rights) {
        todo!()
    }
    /// Lowers or removes entries, and notes in `out` what every CPU has to forget.
    pub(crate) fn restrict(&mut self, r: VaRange, to: Option<Rights>, out: &mut Shootdown<'_, S>) {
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
    /// Every entry that was lowered is inside. `None`: there was none, so there's nothing to flush.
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
