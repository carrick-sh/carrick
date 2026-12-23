//! Page tables: a cache of the page maps. Only [`Tables`] writes an entry (PAGE).
#![expect(
    clippy::disallowed_types,
    reason = "an entry's partner is the CPU, which reads it at any time"
)]
use crate::{
    Array, Counted, NoMemory, Space, Sys,
    frames::PageSlot,
    space::{AT_ONCE, page_of},
};
use carrick_arch::{Arch, Entry, Flush, Frame, PAGE, Pages, PteFormat, Rights, UserVa, VaRange};
use carrick_sync::{At, Law, Level, MaySleep};
use carrick_wire::{Count, check, index, must, stop, wrong};
use core::{
    mem::{self, ManuallyDrop},
    sync::atomic::{
        AtomicU64,
        Ordering::{Relaxed, Release},
    },
};

/// In a table. There are four levels of them, and those at level 0 name pages.
const ENTRIES: usize = PAGE / 8;
/// So many entries of the first table are the program's. The rest are the kernel's.
const PROGRAMS: usize = index(number(UserVa::END, 3)) + 1;
/// Which table's worth of addresses this one is in, counted from 0, or which page if `level` is 0.
///
/// Bare until #4616: an address, a level, and which table or page of that level it is in.
const fn number(va: u64, level: u32) -> u64 {
    va / PAGE as u64 / (ENTRIES as u64).pow(level)
}

pub(crate) struct Tables<S: Sys> {
    /// The first table, which the space's root names. It names all others, and they are freed only
    /// with the space.
    first: Counted<S>,
    /// There are new entries, and a CPU may not see them yet.
    unpublished: bool,
}
impl<S: Sys> Law for Tables<S> {
    /// Nothing waits for an entry. But whoever sees the lock open may use what was filled.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {
        if cfg!(debug_assertions) {
            check(!self.unpublished, "PAGE: new entries weren't published");
        }
    }
}
type Pte<S> = <<S as Sys>::A as Arch>::Pte;
fn entries<S: Sys>(table: Frame) -> &'static [AtomicU64; ENTRIES] {
    // SAFETY: a table is a frame of entries for as long as the space lives, and all their uses are
    // atomic.
    unsafe { S::A::window(table).cast().as_ref() }
}
/// The tables that these entries name.
fn tables_in<S: Sys>(entries: &[AtomicU64]) -> impl Iterator<Item = Frame> {
    entries
        .iter()
        .filter_map(|entry| match Pte::<S>::decode(entry.load(Relaxed)) {
            Entry::Table(next) => Some(next),
            Entry::Absent | Entry::Page(..) => None,
        })
}

impl<S: Sys> Tables<S> {
    pub(crate) fn new(first: Counted<S>) -> Tables<S> {
        if wrong!(RootStaysOut) {
            let _once_more = ManuallyDrop::new(first.clone());
        }
        Tables {
            first,
            unpublished: false,
        }
    }
    /// The entry for the page at `va`. A table that is missing on the way comes from `spare`.
    fn entry(&self, va: UserVa, mut spare: Option<&mut Spare<S>>) -> Option<&'static AtomicU64> {
        let entry_in = |table: Frame, level| {
            let n = index(number(va.get(), level)) % ENTRIES;
            must(entries::<S>(table).get(n), "a table has that many entries")
        };
        let mut table = self.first.frame();
        for level in [3, 2, 1] {
            let entry = entry_in(table, level);
            table = match Pte::<S>::decode(entry.load(Relaxed)) {
                Entry::Table(next) => next,
                Entry::Absent => {
                    let next = must(spare.as_mut()?.0.pop(), "too few tables were taken");
                    let next = next.into_frame();
                    // After its zeros, so that no CPU finds anything else in it.
                    entry.store(Pte::<S>::encode(Entry::Table(next)), Release);
                    next
                }
                Entry::Page(..) => stop("PAGE: a page is where a table should be"),
            };
        }
        Some(entry_in(table, 0))
    }
    /// Absent to present. Never from one page to another.
    pub(crate) fn fill(
        &mut self,
        va: UserVa,
        page: &PageSlot<S>,
        to: Rights,
        spare: Option<&mut Spare<S>>,
    ) {
        let page = must(page.frame(), "PAGE: an entry for a page that isn't there");
        let entry = must(self.entry(va, spare), "every table was made");
        let old = Pte::<S>::decode(entry.load(Relaxed));
        check(
            old == Entry::Absent,
            "PAGE: an entry goes from one page to another",
        );
        entry.store(Pte::<S>::encode(Entry::Page(page, to)), Release);
        self.unpublished = true;
    }
    /// Before the lock opens after [`fill`](Tables::fill).
    pub(crate) fn publish(&mut self) {
        if wrong!(EntriesNotPublished) {
            return;
        }
        S::A::publish_entries();
        self.unpublished = false;
    }
    /// Gives the pages that are present other rights, or takes them out. `out` flushes if any entry has
    /// changed. That goes for a right that is only added, too: a CPU may still have the old entry, and
    /// refuse what is allowed now (Intel SDM Vol. 3, 5.10.4.3; Arm 101811, section 8).
    pub(crate) fn change(&mut self, r: VaRange, to: Option<Rights>, out: &mut Shootdown<'_, S>) {
        for n in 0..r.pages.0 {
            let Some(entry) = self.entry(page_of(r, n), None) else {
                continue;
            };
            let old = Pte::<S>::decode(entry.load(Relaxed));
            let Entry::Page(page, had) = old else {
                continue;
            };
            let new = to.map_or(Entry::Absent, |to| Entry::Page(page, to));
            if new != old {
                entry.store(Pte::<S>::encode(new), Release);
                if wrong!(AddedRightDoesntFlush) && to.is_some_and(|to| to.write && !had.write) {
                    continue;
                }
                out.note(r);
            }
        }
    }
}
impl<S: Sys> Drop for Tables<S> {
    /// No CPU has the space any more. The first table goes with its field.
    fn drop(&mut self) {
        if wrong!(TablesStayOut) {
            return;
        }
        // SAFETY: `entry` got it from `into_frame`, and nobody finds it again: whatever names it is
        // given back after it, and never read again.
        let give_back = |table| drop(unsafe { Counted::<S>::from_frame(table) });
        let first = entries::<S>(self.first.frame());
        for upper in tables_in::<S>(first.split_at(PROGRAMS).0) {
            for middle in tables_in::<S>(entries::<S>(upper)) {
                tables_in::<S>(entries::<S>(middle)).for_each(give_back);
                give_back(middle)
            }
            give_back(upper)
        }
    }
}

/// Frames for page tables, taken before the lock. What is left over goes back.
pub(crate) struct Spare<S: Sys>(Array<Counted<S>, S>);
impl<S: Sys> Spare<S> {
    /// As many as `range` can need at most.
    pub(crate) fn for_all<H: MaySleep>(
        at: &mut At<'_, H>,
        range: VaRange,
    ) -> Result<Spare<S>, NoMemory> {
        let last = range.start.get() + (range.pages.0.max(1) * PAGE) as u64 - 1;
        let tables = |level| number(last, level) - number(range.start.get(), level) + 1;
        let most = index(tables(1) + tables(2) + tables(3));
        let mut all = Array::new();
        all.reserve(at, most)?;
        for _ in 0..most {
            check(
                all.push(S::memory().frames.take(at)?).is_ok(),
                "there is room for all of them",
            )
        }
        Ok(Spare(all))
    }
}

/// What was changed in the page tables, and what a CPU may still remember of it.
#[must_use = "every CPU has to flush: call `release`"]
pub struct Shootdown<'s, S: Sys> {
    space: &'s Space<S>,
    range: Option<VaRange>,
    /// Out of the tables and out of their mapping. A CPU may still use them.
    pages: [PageSlot<S>; AT_ONCE],
    /// Bare: a count of pages.
    used: usize,
}
impl<'s, S: Sys> Shootdown<'s, S> {
    pub(crate) fn new(space: &'s Space<S>) -> Shootdown<'s, S> {
        Shootdown {
            space,
            range: None,
            pages: [const { PageSlot::empty() }; AT_ONCE],
            used: 0,
        }
    }
    /// For so many pages more.
    ///
    /// Bare: a count of pages.
    pub(crate) fn room(&self) -> usize {
        AT_ONCE - self.used
    }
    /// Keeps `page` until every CPU has flushed. Gives it back if there's no room.
    pub(crate) fn add(&mut self, page: PageSlot<S>) -> Result<(), PageSlot<S>> {
        match self.pages.get_mut(self.used) {
            Some(place) => *place = page,
            None => return Err(page),
        }
        self.used += 1;
        Ok(())
    }
    /// Something in `r` has changed. One flush does for all of it.
    fn note(&mut self, r: VaRange) {
        let pages = if wrong!(FlushesOnePage) {
            Pages(1)
        } else {
            r.pages
        };
        let r = VaRange { pages, ..r };
        let end = |r: VaRange| r.start.get() + (r.pages.0 * PAGE) as u64;
        let (start, end) = match self.range {
            Some(old) => (old.start.min(r.start), end(old).max(end(r))),
            None => (r.start, end(r)),
        };
        let pages = Pages(index((end - start.get()) / PAGE as u64));
        self.range = Some(VaRange { start, pages });
    }
    /// Flushes, waits for every CPU, and gives back the pages. After that it's empty, and can be used again.
    /// Nobody waits for a flush while holding a spinlock.
    pub fn release<H: MaySleep>(&mut self, _: &mut At<'_, H>) {
        self.flush()
    }
    fn flush(&mut self) {
        if let Some(range) = self.range.take() {
            S::count(Count::Flush);
            if wrong!(PagesGoBeforeTheFlush) {
                self.pages = [const { PageSlot::empty() }; AT_ONCE]
            }
            if !wrong!(ProtectDoesntFlush) {
                S::A::flush(self.space.root(), range).wait()
            }
        }
        let used = mem::take(&mut self.used);
        for page in self.pages.iter_mut().take(used) {
            *page = PageSlot::empty()
        }
    }
}
impl<S: Sys> Drop for Shootdown<'_, S> {
    fn drop(&mut self) {
        if cfg!(debug_assertions) {
            check(self.range.is_none(), "PAGE: nobody released a shootdown");
        }
        self.flush()
    }
}
