//! Page tables: a cache of the page maps. Only [`Tables`] writes an entry (PAGE).
use crate::{Counted, PageRef, Ref, Space, Sys};
use carrick_arch::{Rights, UserVa, VaRange};
use carrick_sync::{At, Law, Level, MaySleep};
use carrick_wire::wrong;
use core::{marker::PhantomData, mem::ManuallyDrop};

pub(crate) struct Tables<S: Sys> {
    /// The first table, which the space's root names.
    first: Counted<S>,
    /// Every table under it. They are freed only with the space.
    tables: PhantomData<Counted<S>>,
}
impl<S: Sys> Tables<S> {
    pub(crate) fn new(first: Counted<S>) -> Tables<S> {
        if wrong!(RootStaysOut) {
            let _once_more = ManuallyDrop::new(first.clone());
        }
        Tables {
            first,
            tables: PhantomData,
        }
    }
    /// Absent to present, or more rights for the same page. Never from one page to another.
    pub(crate) fn fill(&mut self, va: UserVa, page: &PageRef<S>, to: Rights) {
        todo!("T3b: page tables")
    }
    /// Lowers or removes entries. What leaves goes into `out`.
    pub(crate) fn restrict(&mut self, r: VaRange, to: Option<Rights>, out: &mut Shootdown<S>) {
        todo!("T3b: page tables")
    }
}
impl<S: Sys> Law for Tables<S> {
    /// Nothing waits for an entry.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Pages that have left the page tables. It owns them until every CPU has flushed.
#[must_use = "a dropped `Shootdown` stops a test build: call `release`"]
pub struct Shootdown<S: Sys> {
    space: Ref<Space<S>>,
    range: VaRange,
    pages: PhantomData<PageRef<S>>,
}
impl<S: Sys> Shootdown<S> {
    /// Flushes, waits for every CPU, and then lets go of the pages. Nobody waits for that while
    /// holding a spinlock.
    pub fn release<H: MaySleep>(self, at: &mut At<'_, H>) {
        todo!("T3b: page tables")
    }
}
