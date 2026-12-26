//! How far a touch may go beyond the page that somebody asked for.
//!
//! It may bring other pages along: the next ones of new memory, those around a page of a file, and all that a new child has already.
//! Each of them asks [`Layout::nearby`] first. Only that makes a [`Nearby`], and only pages of one get an entry that nobody has asked
//! for. So whatever a touch must stay out of is said once, here:
//! - Another mapping, which may have other rights.
//! - Another block, which may have no page table.
//! - What a [move](Space::relocate) takes away. It has made sure that nothing there needs any more memory, and lets go of the list
//!   between two steps. At the new place nothing is mapped before all pages are there.
use super::*;

/// Pages side by side that one touch may bring. They are in one mapping and in one block, and none of them moves just now.
#[derive(Clone, Copy)]
pub(super) struct Nearby(VaRange);
impl<S: Sys> Layout<S> {
    /// Those around `page`, which is in this `mapping` and doesn't move.
    pub(super) fn nearby(&self, start: UserVa, mapping: &Mapping<S>, page: UserVa) -> Nearby {
        let block = BlockNr::of(page).start();
        let (mut first, mut end) = (block, end_of(block, Pages(SLOTS)));
        if !wrong!(ATouchGoesBeforeItsMapping) {
            first = first.max(start)
        }
        if !wrong!(ATouchGoesPastItsMapping) {
            end = end.min(end_of(start, mapping.pages))
        }
        if let Some(ActiveMove {
            moves: Moves { from, .. },
            ..
        }) = self.moves
            && !wrong!(ATouchBringsWhatMoves)
        {
            if from.start > page {
                end = end.min(from.start.get())
            } else if let Some(behind) = UserVa::new(from.end()).filter(|behind| *behind <= page) {
                first = first.max(behind)
            }
        }
        Nearby(VaRange::up_to(first, end))
    }
}
impl Nearby {
    /// `page` and those behind it, `pages` at most.
    pub(super) fn from(self, page: UserVa, pages: Pages) -> Nearby {
        let left = Pages(index((self.0.end() - page.get()) / PAGE as u64));
        Nearby(VaRange {
            start: page,
            pages: left.min(pages),
        })
    }
    /// Those that lie with `page` in the same row of `many`.
    pub(super) fn in_row(self, page: UserVa, many: Pages) -> Nearby {
        let row = page.get() & !(many.bytes() - 1);
        let first = UserVa::new(row).map_or(self.0.start, |row| row.max(self.0.start));
        Nearby(VaRange::up_to(
            first,
            (row + many.bytes()).min(self.0.end()),
        ))
    }
    pub(super) fn range(self) -> VaRange {
        self.0
    }
    /// How many of them come before `page`.
    pub(super) fn before(self, page: UserVa) -> Pages {
        Pages(index((page.get() - self.0.start.get()) / PAGE as u64))
    }
}
