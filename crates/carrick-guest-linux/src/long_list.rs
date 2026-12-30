//! A list of records that a program gives to a call, as long as its limits let it be. `poll`'s is one: with half a million open
//! files it takes 4 MiB.
//!
//! Its copy is in pages that may lie anywhere, because so many frames side by side are often not there. And whoever goes through
//! it gives way after each page, with [`Cx::in_portions`].
use crate::{args::not_copied, linux::Early};
use carrick_arch::{PAGE, Pages};
use carrick_kernel::Cx;
use carrick_mem::{Array, Held, Map, NoMemory, Sys, TakeError, Transfer, UserRange, Vacant};
use carrick_sync::{At, Top};
use carrick_wire::{Record, check, must, received, wrong};
use core::num::NonZeroUsize;

/// Nothing yet. Whoever keeps lists for the running program counts their pages here, as they come.
pub(crate) fn held_for<S: Sys>(cx: &Cx<'_, S>) -> Held<S> {
    Held::nothing(cx.process().container().tally().clone())
}
pub(crate) struct LongList<T, S: Sys> {
    /// Where it came from.
    range: UserRange,
    /// How long it is, is up to the program. So it pays for it.
    _held: Held<S>,
    pages: Map<Nth, Array<T, S>, S>,
}
/// Which page of a list.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Nth(u32);
impl Nth {
    fn next(self) -> Nth {
        Nth(must(self.0.checked_add(1), "2^32 pages of a list"))
    }
}
impl<T: Record, S: Sys> LongList<T, S> {
    /// So many are in a page.
    const IN_A_PAGE: usize = PAGE / size_of::<T>();
    /// And they are so long.
    const PART: NonZeroUsize = NonZeroUsize::new(Self::IN_A_PAGE * size_of::<T>()).unwrap();

    /// All that is in `range`, one record behind the other. So whoever checks them checks the copy. If it isn't all there,
    /// nobody has seen any of it. ENOMEM if there's no room for it.
    pub(crate) fn copy(cx: &mut Cx<'_, S>, range: UserRange) -> Result<Self, Early> {
        let held = held_for(cx);
        let mut all = LongList::empty(&mut cx.at, range, held)?;
        all.each_page(cx, |cx, page, part| {
            let count = must(part.len().checked_div(size_of::<T>()), "as above");
            let mut from = Transfer::new(&cx.space, part);
            let done = (0..count).try_for_each(|_| {
                let one = received(|to| from.get(&mut cx.at, &cx.me, to))?;
                check(page.push(one).is_ok(), "there is room for all of them");
                Ok(())
            });
            done.map_err(|why| not_copied(cx, why).into())
        })?;
        Ok(all)
    }
    /// Room for all that is in `range`, or for nothing.
    fn empty(at: &mut At<'_, Top>, range: UserRange, mut held: Held<S>) -> Result<Self, TakeError> {
        let mut pages = Map::new();
        if wrong!(AListEndsAt2MiB) && range.len() > 2 << 20 {
            return Err(NoMemory.into());
        }
        let records = range.len().checked_div(size_of::<T>());
        let (mut left, mut nth) = (must(records, "a record has a size"), Nth(0));
        while left > 0 {
            let some = left.min(Self::IN_A_PAGE);
            let mut page = Array::new();
            let room = page.reserve(at, some).and_then(|()| Vacant::new(at));
            if wrong!(ALongListIsCutShort) && matches!(room, Err(TakeError::NoMemory)) {
                break;
            }
            let before = pages.insert(room?, nth, page);
            held.more(Pages(1));
            check(before.is_none(), "each page is there once");
            (left, nth) = (left.saturating_sub(some), nth.next())
        }
        Ok(LongList {
            range,
            _held: held,
            pages,
        })
    }
    /// A list of the same length, for the same place, with `one` in all of it.
    pub(crate) fn as_long(&self, cx: &mut Cx<'_, S>, one: T) -> Result<Self, Early> {
        let held = held_for(cx);
        let mut all = LongList::empty(&mut cx.at, self.range, held)?;
        all.each_page(cx, |_, page, part| {
            let count = must(
                part.len().checked_div(size_of::<T>()),
                "a record has a size",
            );
            for _ in 0..count {
                check(page.push(one).is_ok(), "there is room for all of them")
            }
            Ok(())
        })?;
        Ok(all)
    }
    /// The page of a record, and its place there.
    ///
    /// Bare: `n` counts the records of a list from its start.
    fn place(n: usize) -> Option<(Nth, usize)> {
        let page = u32::try_from(n.checked_div(Self::IN_A_PAGE)?).ok()?;
        Some((Nth(page), n.checked_rem(Self::IN_A_PAGE)?))
    }
    /// `None` behind the end.
    ///
    /// Bare: a place in the list.
    pub(crate) fn get(&self, n: usize) -> Option<&T> {
        let (page, n) = Self::place(n)?;
        self.pages.get(&page)?.get(n)
    }
    /// Bare: as [`get`](LongList::get).
    pub(crate) fn get_mut(&mut self, n: usize) -> Option<&mut T> {
        let (page, n) = Self::place(n)?;
        self.pages.get_mut(&page)?.get_mut(n)
    }
    /// One page after the other, and where in the program it came from.
    pub(crate) fn each_page(
        &mut self,
        cx: &mut Cx<'_, S>,
        mut each: impl FnMut(&mut Cx<'_, S>, &mut Array<T, S>, UserRange) -> Result<(), Early>,
    ) -> Result<(), Early> {
        let (pages, mut nth) = (&mut self.pages, Nth(0));
        cx.in_portions(self.range, Self::PART, |cx, part| {
            let page = must(pages.get_mut(&nth), "there is a page for each part");
            nth = nth.next();
            each(cx, page, part)
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::Arg;
    use carrick_ladder::{
        alone::alone,
        fake_cpu::{Fake, Refuse, Setup},
        one_each::own_errands,
    };
    use carrick_linux_abi::PollFd;
    use carrick_mem::{Bytes, Tally};
    use carrick_wire::Count;
    use core::iter;
    use std::vec::Vec;

    fn pieces() -> u64 {
        let counts = Fake::counts();
        counts[Count::PieceOut as usize] - counts[Count::PieceBack as usize]
    }
    /// All that the heap has without a new frame, in pieces of every size.
    fn spare(at: &mut At<'_, Top>) -> Vec<Bytes<Fake>> {
        let sizes = (6..=12).map(|bits| 1usize << bits);
        let mut piece = |len| Bytes::new(at, &[0; PAGE][..len]).ok();
        let all = || sizes.flat_map(|len| iter::from_fn(|| piece(len)).collect::<Vec<_>>());
        Refuse::From(0).during(|| all().collect()).0
    }
    /// There is room for all of a list or for nothing, wherever memory ends. Each page of it takes a frame, and the map of them
    /// takes one. Every one of these is refused in turn: once alone, and once with all that come after it.
    #[test]
    fn no_memory_for_a_long_list() {
        const PAGES: u32 = 5;
        let len = u64::from(PAGES) * PAGE as u64;
        let list = Arg::new(0x1000).buffer_of_read_or_write(Arg::new(len));
        let list = list.expect("in the user half");
        let setup = Setup {
            cpus: 1,
            ram: 8 << 20,
            drain: own_errands,
        };
        let test = |at: &mut At<'_, Top>| {
            let tally = Tally::new(at).expect("there is memory");
            for kind in [Refuse::Only, Refuse::From] {
                for n in 0..=PAGES + 1 {
                    let spare = spare(at);
                    let before = pieces();
                    let held = Held::nothing(tally.clone());
                    let (made, refused) =
                        kind(n).during(|| LongList::<PollFd, Fake>::empty(at, list, held).is_ok());
                    assert_eq!(refused, n <= PAGES, "a frame for each, {:?}", kind(n));
                    assert_eq!(made, !refused, "a list, {:?}", kind(n));
                    own_errands(&mut at.lend());
                    assert_eq!(pieces(), before, "left behind, {:?}", kind(n));
                    drop(spare);
                    own_errands(&mut at.lend());
                }
            }
        };
        alone("long_list::tests::no_memory_for_a_long_list", || {
            _ = Fake::run(setup, |_, at, _| test(at))
        })
    }
}
