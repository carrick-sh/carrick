//! Page tables: a cache of the page maps. Only [`Tables`] writes an entry (PAGE).
#![expect(
    clippy::disallowed_types,
    reason = "an entry's partner is the CPU, which reads it at any time"
)]
use crate::{Array, Counted, NoMemory, Space, Sys, frames::PageSlot, space::AT_ONCE};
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
    fn entry(
        &self,
        va: UserVa,
        mut spare: Option<&mut Spare<S>>,
    ) -> Result<&'static AtomicU64, Missing> {
        let entry_in = |table: Frame, level| {
            let n = index(number(va.get(), level)) % ENTRIES;
            must(entries::<S>(table).get(n), "a table has that many entries")
        };
        let mut table = self.first.frame();
        for level in [3, 2, 1] {
            let entry = entry_in(table, level);
            let missing = Missing(level as usize);
            table = match Pte::<S>::decode(entry.load(Relaxed)) {
                Entry::Table(next) => next,
                Entry::Absent => {
                    let next = must(
                        spare.as_mut().ok_or(missing)?.0.pop(),
                        "too few tables were taken",
                    );
                    let next = next.into_frame();
                    // After its zeros, so that no CPU finds anything else in it.
                    entry.store(Pte::<S>::encode(Entry::Table(next)), Release);
                    next
                }
                Entry::Page(..) => stop("PAGE: a page is where a table should be"),
            };
        }
        Ok(entry_in(table, 0))
    }
    /// What a program may do at `va` as things are, if the page is there.
    pub(crate) fn look(&self, va: UserVa) -> Result<Option<Rights>, Missing> {
        let entry = self.entry(va, None)?.load(Relaxed);
        Ok(match Pte::<S>::decode(entry) {
            Entry::Page(_, rights) => Some(rights),
            Entry::Absent | Entry::Table(_) => None,
        })
    }
    /// Absent to present. Never from one page to another.
    ///
    /// Without `spare`, a page that has no table yet stays without an entry, and its first touch makes both. A page
    /// may be there without a table, because a new child has none. So nobody can count on a table but those who have
    /// brought them.
    pub(crate) fn fill(
        &mut self,
        va: UserVa,
        page: &PageSlot<S>,
        to: Rights,
        spare: Option<&mut Spare<S>>,
    ) {
        let rights = if wrong!(ShowOpensSharedPages) {
            to
        } else {
            rights_now(to, page)
        };
        let page = must(page.frame(), "PAGE: an entry for a page that isn't there");
        let entry = match self.entry(va, spare) {
            Ok(entry) => entry,
            Err(_) if wrong!(AMappingHasItsTables) => stop("every table was made"),
            Err(_) => return,
        };
        let old = Pte::<S>::decode(entry.load(Relaxed));
        check(
            old == Entry::Absent,
            "PAGE: an entry goes from one page to another",
        );
        entry.store(Pte::<S>::encode(Entry::Page(page, rights)), Release);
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
    /// If the page at `va` is present, it gets other rights, or it goes out. `out` flushes if that changes its
    /// entry. That goes for a right that is only added, too: a CPU may still have the old entry, and refuse what
    /// is allowed now (Intel SDM Vol. 3, 5.10.4.3; Arm 101811, section 8).
    pub(crate) fn change(
        &mut self,
        va: UserVa,
        page: &PageSlot<S>,
        to: Option<Rights>,
        out: &mut Shootdown<'_, S>,
    ) {
        let Ok(entry) = self.entry(va, None) else {
            return;
        };
        let old = Pte::<S>::decode(entry.load(Relaxed));
        let Entry::Page(frame, had) = old else {
            return;
        };
        check(
            page.frame() == Some(frame),
            "PAGE: an entry names another page than the mapping",
        );
        let to = if wrong!(ProtectOpensSharedPages) {
            to
        } else {
            to.map(|to| rights_now(to, page))
        };
        let new = to.map_or(Entry::Absent, |to| Entry::Page(frame, to));
        if new != old || wrong!(WhatStaysIsFlushed) {
            entry.store(Pte::<S>::encode(new), Release);
            if wrong!(AddedRightDoesntFlush) && to.is_some_and(|to| to.write && !had.write) {
                return;
            }
            out.note(va);
        }
    }
}
/// What a program may do with this page now. Only `Tables` writes entries, and it always asks here, whatever rights
/// a mapping has. So nobody may write where another space would see it (PAGE).
fn rights_now<S: Sys>(mapping: Rights, page: &PageSlot<S>) -> Rights {
    Rights {
        write: mapping.write && !page.is_shared(),
        ..mapping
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

/// So many tables are missing on the way to a page.
#[derive(Clone, Copy)]
pub(crate) struct Missing(pub(crate) usize);
/// Frames for page tables, taken before the lock on them. What is left over goes back.
pub(crate) struct Spare<S: Sys>(Array<Counted<S>, S>);
impl<S: Sys> Spare<S> {
    pub(crate) const fn none() -> Spare<S> {
        Spare(Array::new())
    }
    pub(crate) fn covers(&self, Missing(n): Missing) -> bool {
        self.0.len() >= n
    }
    /// How many aren't used yet.
    ///
    /// Bare: a count of frames.
    pub(crate) fn left(&self) -> usize {
        self.0.len()
    }
    /// Until there are so many. If one is missing, those that came stay here.
    pub(crate) fn fill<H: MaySleep>(
        &mut self,
        at: &mut At<'_, H>,
        Missing(n): Missing,
    ) -> Result<(), NoMemory> {
        self.0.reserve(at, n.saturating_sub(self.0.len()))?;
        while self.0.len() < n {
            check(
                self.0.push(S::memory().frames.take(at)?).is_ok(),
                "there is room for all of them",
            )
        }
        Ok(())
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
    /// The entry for this page has changed. One flush does for all from the lowest to the highest.
    fn note(&mut self, va: UserVa) {
        let page = VaRange {
            start: va,
            pages: Pages(1),
        };
        let end = |r: VaRange| r.start.get() + (r.pages.0 * PAGE) as u64;
        self.range = Some(match self.range {
            None => page,
            Some(old) if wrong!(FlushesOnePage) => old,
            Some(old) => {
                let start = old.start.min(va);
                let end = end(old).max(end(page));
                let pages = Pages(index((end - start.get()) / PAGE as u64));
                VaRange { start, pages }
            }
        })
    }
    /// Flushes, waits for every CPU, and gives back the pages. After that it's empty, and can be used again.
    /// Nobody waits for a flush while holding a spinlock.
    pub fn release<H: MaySleep>(&mut self, _: &mut At<'_, H>) {
        self.flush()
    }
    /// For the mistakes: it says that every CPU has flushed, and none has. Its pages never come back.
    pub(crate) fn pretend(&mut self) {
        S::count(Count::Flush);
        (self.range, self.used) = (None, 0);
        for page in &mut self.pages {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            mem::forget(mem::replace(page, PageSlot::empty()))
        }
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
