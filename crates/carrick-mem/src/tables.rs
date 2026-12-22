//! Page tables: a cache of the page maps. Only [`Tables`] writes an entry (PAGE).
use crate::{PageRef, Ref, Space, Sys};
use carrick_arch::{Arch, Rights, UserVa, VaRange};
use carrick_sync::{At, Law, Level};
use core::marker::PhantomData;

pub(crate) struct Tables<S: Sys> {
    root: <S::A as Arch>::Root,
}
impl<S: Sys> Tables<S> {
    /// Absent to present, or more rights for the same page. Never from one page to another.
    pub(crate) fn fill(&mut self, va: UserVa, page: &PageRef<S>, to: Rights) {
        todo!()
    }
    /// Lowers or removes entries. What leaves goes into `out`.
    pub(crate) fn restrict(&mut self, r: VaRange, to: Option<Rights>, out: &mut Shootdown<S>) {
        todo!()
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
    /// Flushes, waits for every CPU, and then lets go of the pages.
    pub fn release<H: carrick_sync::MaySleep>(self, at: &mut At<'_, H>) {
        todo!()
    }
}
