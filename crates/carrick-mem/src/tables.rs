//! Page tables: a cache of the page maps. Only [`Tables`] writes an entry (PAGE), and only whoever has the space's list alone gets a
//! `&mut Tables`.
#![expect(
    clippy::disallowed_types,
    reason = "an entry's partner is the CPU, which reads it at any time"
)]
use crate::{
    Array, Counted, NoMemory, PageRef, Space, Sys,
    frames::gives_soon,
    list::{List, PageSlot, Turn},
    space::{AT_ONCE, page_of},
};
use carrick_arch::{
    Arch, Entry, Flush, Frame, PAGE, Pages, PteFormat, Rights, Told, UserVa, VaRange,
};
use carrick_sync::{At, AtomU64, MayAllocate, MaySleep};
use carrick_wire::{Count, check, index, must, stop, wrong};
use core::{
    array,
    mem::{self, ManuallyDrop},
    sync::atomic::{
        AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
};

/// In a table.
const ENTRIES: usize = PAGE / 8;
/// So many entries of the first table are the program's. The rest are the kernel's.
const PROGRAMS: usize = index(UserVa::END / (PAGE * ENTRIES.pow(3)) as u64) + 1;
/// So many levels a table is above those that name pages.
#[derive(Clone, Copy)]
struct Above(u32);
impl Above {
    const PAGES: Above = Above(0);
    /// Those that name tables, from the first one down.
    const TABLES: [Above; 3] = [Above(3), Above(2), Above(1)];
}

pub(crate) struct Tables<S: Sys> {
    /// The first table, which the space's root names. It names all others. They go with the space, or before that in
    /// [`remove`](Tables::remove).
    first: Counted<S>,
    /// There are new entries, and a CPU may not see them yet.
    unpublished: bool,
    /// So many entries have come that [`Counts`] hasn't heard of yet.
    come: Pages,
}
/// How many entries there are, and how many there were at most. It lies beside the list, so nobody has to wait for whoever has that: a program
/// that ends asks too, and another one may still use its memory.
pub(crate) struct Counts<S: Sys> {
    /// So many have come from threads that touched a page beside others.
    beside: Beside<S>,
    /// So many have come while somebody had the list alone, less all that have gone. If pages go that came one beside the other, that's less
    /// than nothing.
    alone: S::U64,
    /// The most that there were before some of them went. It's only brought up to date then: at no other moment, but for now, can
    /// there be more than ever.
    most: S::U64,
}
impl<S: Sys> Counts<S> {
    pub(crate) fn new() -> Self {
        Counts {
            beside: Beside::new(),
            alone: S::U64::new(0),
            most: S::U64::new(0),
        }
    }
    /// If some come and go meanwhile, it may say less than there are, and never more. For that, the order of the looks is the other way
    /// round than whoever takes some out has written.
    pub(crate) fn most(&self) -> Pages {
        let beside = self.beside.sum();
        let now = self.alone.load(Acquire).wrapping_add(beside).cast_signed();
        let now = Pages(index(now.max(0).cast_unsigned()));
        now.max(Pages(index(self.most.load(Relaxed))))
    }
    /// Only whoever has the list alone calls these two, so nobody else writes.
    fn has_more(&self, Pages(n): Pages) {
        let all = self.alone.load(Relaxed).wrapping_add(n as u64);
        self.alone.store(all, Relaxed)
    }
    fn has_fewer(&self, Pages(n): Pages) {
        if n == 0 {
            return;
        }
        if !wrong!(ThePeakGoesWithItsPages) {
            self.most.store(self.most().0 as u64, Relaxed)
        }
        let left = self.alone.load(Relaxed).wrapping_sub(n as u64);
        check(
            left.wrapping_add(self.beside.sum()).cast_signed() >= 0,
            "PAGE: more entries went than came",
        );
        self.alone.store(left, Release)
    }
    /// One more has come beside others.
    pub(crate) fn has_one_beside(&self) {
        if !wrong!(ASharedTouchIsntCounted) {
            self.beside.has_one_more()
        }
    }
}
/// What the CPUs count while they share the list. Each has a place of its own, up to eight of them. With one place for all,
/// `touches-4-apart` seemed to take longer: 1.19 times as long as without a count, and somewhere from 1.02 to 1.55 (#5146).
struct Beside<S: Sys>([OfACpu<S>; 8]);
/// As far from the next one as a line of an x86-64's cache is long. An M4's is twice as long, so two CPUs share one there. All of
/// this goes over the stack once, as a new space, and there's no room for more.
///
/// `had` is a count of pages, which only grows.
struct OfACpu<S: Sys> {
    had: S::U64,
    _far: [u64; 7],
}
impl<S: Sys> Beside<S> {
    fn new() -> Self {
        Beside(array::from_fn(|_| OfACpu {
            had: S::U64::new(0),
            _far: [0; 7],
        }))
    }
    /// Relaxed: whoever takes some out has the list, and that brings with it what others did there.
    fn has_one_more(&self) {
        let cpu = S::A::cpu().id.0 as usize;
        let place = must(self.0.get(cpu % self.0.len()), "one of the places");
        #[cfg(carrick_planted)]
        if wrong!(TwoTouchesCountOnce) {
            let all = &self.0[0].had;
            let had = all.load(Relaxed);
            // Here another CPU comes in between, in the model.
            S::between_claim_and_entry();
            return all.store(had + 1, Relaxed);
        }
        place.had.add(1, Relaxed);
    }
    /// Bare: a count of pages.
    fn sum(&self) -> u64 {
        self.0.iter().map(|cpu| cpu.had.load(Acquire)).sum()
    }
}
type Pte<S> = <<S as Sys>::A as Arch>::Pte;
fn entries<'t, S: Sys>(table: Frame) -> &'t [AtomicU64; ENTRIES] {
    // SAFETY: whoever calls it has the `Tables`, and forgets the entries before it removes the table. Until then that is a
    // frame of entries, and all their uses are atomic.
    unsafe { S::A::window(table).cast().as_ref() }
}
/// The entry on the way to `va` in a table of this level.
fn entry_in<'t, S: Sys>(table: Frame, va: UserVa, Above(level): Above) -> &'t AtomicU64 {
    let each_has = (PAGE * ENTRIES.pow(level)) as u64;
    let n = index(va.get() / each_has) % ENTRIES;
    must(entries::<S>(table).get(n), "a table has that many entries")
}
/// The entries for the pages of a turn, in the table that has them all.
fn entries_in<'t, S: Sys>(table: Frame, turn: VaRange) -> &'t [AtomicU64] {
    let first = index(turn.start.get() / PAGE as u64) % ENTRIES;
    let behind = entries::<S>(table).get(first..);
    let entries = behind.and_then(|entries| entries.get(..turn.pages.0));
    must(entries, "PAGE: a turn goes on in another table")
}
/// An entry of a table that names other tables. Nobody can write a page into it, and nobody can pass over one that is there: this
/// is the only way to read such an entry, and it stops.
#[derive(Clone, Copy)]
struct NamesTable<'t>(&'t AtomicU64);
impl NamesTable<'_> {
    fn next<S: Sys>(self) -> Option<Frame> {
        match Pte::<S>::decode(self.0.load(Relaxed)) {
            Entry::Table(next) => Some(next),
            Entry::Absent => None,
            Entry::Page(..) if wrong!(APageAmongTablesIsPassedOver) => None,
            Entry::Page(..) => stop("PAGE: a page is where a table should be"),
        }
    }
    fn set<S: Sys>(self, next: Option<Frame>) {
        let entry = next.map_or(Entry::Absent, Entry::Table);
        self.0.store(Pte::<S>::encode(entry), Release)
    }
}
/// The tables that these entries name.
fn tables_in<S: Sys>(entries: &[AtomicU64]) -> impl Iterator<Item = Frame> {
    entries
        .iter()
        .filter_map(|entry| NamesTable(entry).next::<S>())
}

impl<S: Sys> Tables<S> {
    pub(crate) fn new(first: Counted<S>) -> Tables<S> {
        if wrong!(RootStaysOut) {
            let _once_more = ManuallyDrop::new(first.clone());
        }
        Tables {
            first,
            unpublished: false,
            come: Pages(0),
        }
    }
    /// Before anybody else can have the list, and before anything goes.
    pub(crate) fn tells(&mut self, counts: &Counts<S>) {
        counts.has_more(mem::replace(&mut self.come, Pages(0)))
    }
    /// The last table on the way to `va`. One that is missing on the way comes from `spare`.
    fn last_table(&self, va: UserVa, mut spare: Option<&mut Spare<S>>) -> Result<Frame, Missing> {
        let mut table = self.first.frame();
        for level in Above::TABLES {
            let entry = NamesTable(entry_in::<S>(table, va, level));
            let missing = Missing(level.0 as usize);
            table = match entry.next::<S>() {
                Some(next) => next,
                None => {
                    let next = must(
                        spare.as_mut().ok_or(missing)?.0.pop(),
                        "too few tables were taken",
                    );
                    let next = next.into_frame();
                    // After its zeros, so that no CPU finds anything else in it.
                    entry.set::<S>(Some(next));
                    next
                }
            };
        }
        Ok(table)
    }
    /// The table of that level on the way to `va`, if it has come so far down.
    fn table_at(&self, va: UserVa, level: Above) -> Option<Frame> {
        let mut way = Above::TABLES
            .into_iter()
            .take_while(|above| above.0 > level.0);
        way.try_fold(self.first.frame(), |table, above| {
            NamesTable(entry_in::<S>(table, va, above)).next::<S>()
        })
    }
    /// From now on so many tables are missing on the way to `va`, from the last one up. Nothing is in them any more. But a CPU
    /// may still go through them, so `out` keeps them until all have flushed. Returns how many tables were removed.
    pub(crate) fn remove(
        &mut self,
        va: UserVa,
        Missing(n): Missing,
        out: &mut Shootdown<'_, S>,
    ) -> Pages {
        let mut gone = Pages(0);
        for names_it in Above::TABLES.into_iter().rev().take(n) {
            let above = self.table_at(va, names_it);
            let entry = above.map(|above| NamesTable(entry_in::<S>(above, va, names_it)));
            let table = entry.and_then(|entry| Some((entry, entry.next::<S>()?)));
            // A child has a block for each of its parent's, and a table only where it has touched something.
            let Some((entry, table)) = table else {
                continue;
            };
            // The product looks too. This is the last moment to notice, and a look takes far less than a flush.
            let is_empty = entries::<S>(table).iter().all(|entry| {
                S::step();
                Pte::<S>::decode(entry.load(Relaxed)) == Entry::Absent
            });
            check(is_empty, "PAGE: a page table goes, and something is in it");
            entry.set::<S>(None);
            gone.0 += 1;
            // SAFETY: `entry` got it from `into_frame`, and nobody finds it again, because its only name is gone.
            let table = unsafe { Counted::<S>::from_frame(table) };
            if wrong!(ATableGoesBeforeTheFlush) {
                drop(table)
            } else {
                let kept = out.add(PageSlot::new(PageRef::Ram(table)));
                check(kept.is_ok(), "there is room for these tables")
            }
            if !wrong!(ATablesEndIsntFlushed) {
                // For any page that was found through it. That does for all of them (Intel SDM Vol. 3, 5.10.4.1, INVLPG; Arm
                // DDI 0487, TLBI VAE1IS, "from any level of the translation table walk").
                out.note(va)
            }
        }
        gone
    }
    /// The entries for the pages of a turn, if their table is there.
    ///
    /// One last table has all of them, as a block has as many pages. So whoever wants them goes down there once, and not for each
    /// page: a fork does this for all that its program has.
    fn entries_of(&self, turn: VaRange) -> Option<&[AtomicU64]> {
        let table = self.table_at(turn.start, Above::PAGES)?;
        Some(entries_in::<S>(table, turn))
    }
    /// What a program may do at each page of a turn as things are. `None` for one that has no entry.
    pub(crate) fn look_at(&self, turn: VaRange) -> impl Iterator<Item = Option<Rights>> {
        let entries = self.entries_of(turn).unwrap_or_default();
        entries.iter().map(|entry| {
            S::step();
            match Pte::<S>::decode(entry.load(Relaxed)) {
                Entry::Page(_, rights) => Some(rights),
                Entry::Absent | Entry::Table(_) => None,
            }
        })
    }
    /// What a program may do at `va` as things are, if the page is there.
    pub(crate) fn look(&self, va: UserVa) -> Result<Option<Rights>, Missing> {
        let table = self.last_table(va, None)?;
        let order = if wrong!(ALookLoadsEntryRelaxed) {
            Relaxed
        } else {
            // Pairs with the `Release` store in `Tables::fill_one_shared` (and `Tables::fill`), so a CPU that
            // sees a new entry under `LayoutLock::read` also sees the slot claim and zeroed frame written before it.
            Acquire
        };
        let entry = entry_in::<S>(table, va, Above::PAGES).load(order);
        Ok(match Pte::<S>::decode(entry) {
            Entry::Page(_, rights) => Some(rights),
            Entry::Absent | Entry::Table(_) => None,
        })
    }
    /// Absent to present, for each page of the turn that is there. Never from one page to another. `old` says whether some may
    /// have an entry already.
    ///
    /// Without `spare`, pages that have no table yet stay without an entry, and the first touch makes both. A page
    /// may be there without a table, because a new child has none. So nobody can count on a table but those who have
    /// brought them.
    pub(crate) fn fill(
        &mut self,
        mut turn: Turn<'_, S>,
        to: Rights,
        old: Old,
        spare: Option<&mut Spare<S>>,
    ) {
        let table = match self.last_table(turn.range.start, spare) {
            Ok(table) => table,
            Err(_) if wrong!(AMappingHasItsTables) => stop("every table was made"),
            Err(_) => return,
        };
        let slots = turn.slots;
        let [opens, forgets] = match old {
            Old::Stays => [
                wrong!(ABroughtPageMayBeWritten),
                wrong!(ABroughtEntryIsForgotten),
            ],
            Old::Gone => [wrong!(ShowOpensSharedPages), false],
        };
        let mut new = Pages(0);
        for (page, entry) in slots.iter().zip(entries_in::<S>(table, turn.range)) {
            S::step();
            let Some(frame) = page.frame() else { continue };
            match (Pte::<S>::decode(entry.load(Relaxed)), old) {
                (Entry::Absent, _) => new.0 += 1,
                (Entry::Page(its, _), Old::Stays) if its == frame => {
                    if !wrong!(AReadWritesEachEntry) {
                        continue;
                    }
                }
                (Entry::Page(..) | Entry::Table(_), _) => {
                    stop("PAGE: an entry goes from one page to another")
                }
            }
            let rights = if opens { to } else { turn.rights_now(to, page) };
            if !forgets {
                turn.notes(page, rights)
            }
            entry.store(Pte::<S>::encode(Entry::Page(frame, rights)), Release)
        }
        self.come.0 += new.0;
        self.unpublished = true
    }
    /// Absent to present for one newly-claimed page under `LayoutLock::read`, into a leaf table that is already present.
    /// Publishes immediately on this CPU so no unpublished entry can outlive the shared hold.
    pub(crate) fn fill_one_shared(&self, page: UserVa, frame: Frame, rights: Rights) {
        let table = must(
            self.table_at(page, Above::PAGES),
            "PAGE: shared touch requires an existing leaf table",
        );
        let entry = entry_in::<S>(table, page, Above::PAGES);
        S::step();
        check(
            Pte::<S>::decode(entry.load(Relaxed)) == Entry::Absent,
            "PAGE: an entry goes from one page to another",
        );
        entry.store(Pte::<S>::encode(Entry::Page(frame, rights)), Release);
        if ![
            wrong!(ASharedTouchForgetsPublish),
            wrong!(EntriesNotPublished),
        ]
        .contains(&true)
        {
            S::A::publish_entries();
        }
    }
    /// Whoever has the list lets go of it, and then somebody may use what was filled. A test build looks.
    pub(crate) fn are_published(&self) {
        if cfg!(debug_assertions) {
            check(!self.unpublished, "PAGE: new entries weren't published")
        }
    }
    /// Right after [`fill`](Tables::fill), on the same CPU. Only that one can say when what it wrote is there for all others.
    pub(crate) fn publish(&mut self) {
        if wrong!(EntriesNotPublished) {
            return;
        }
        S::A::publish_entries();
        self.unpublished = false;
    }
    /// If the program only gets the right to write to this one page, its entry says so after this. Then nobody else needs to hear of
    /// it: a CPU that still has the old entry finds the same page there and may do less, and it looks again once it has refused
    /// something. Where that isn't enough, [`Arch::may_write_now`] tells every CPU.
    ///
    /// Anything else changes nothing here, and goes the long way: the entry out, a flush, and the new one.
    pub(crate) fn adds_write(
        &mut self,
        root: &<S::A as Arch>::Root,
        mut turn: Turn<'_, S>,
        to: Rights,
    ) -> Result<(), NotOnlyARight> {
        let entries = self.entries_of(turn.range).ok_or(NotOnlyARight)?;
        let ([page], [entry]) = (turn.slots, entries) else {
            return Err(NotOnlyARight);
        };
        S::step();
        let Entry::Page(frame, had) = Pte::<S>::decode(entry.load(Relaxed)) else {
            return Err(NotOnlyARight);
        };
        let to = turn.rights_now(to, page);
        let is_the_pages = page.frame() == Some(frame) || wrong!(ARaiseTrustsTheEntry);
        let runs_as_before = had.execute == to.execute || wrong!(ARaiseTakesAwayRunning);
        if !is_the_pages || !runs_as_before || had.write || !to.write {
            return Err(NotOnlyARight);
        }
        if !wrong!(ARaiseLeavesTheBlockClosed) {
            turn.notes(page, to)
        }
        entry.store(Pte::<S>::encode(Entry::Page(frame, to)), Release);
        S::count(Count::RightBack);
        if S::A::may_write_now(root, turn.range.start) == Told::Everybody {
            S::count(Count::Flush)
        }
        Ok(())
    }
    /// Each page of the turn that is present gets other rights, or it goes out. `out` flushes if that changes an entry. That goes
    /// for a right that is only added, too: a CPU may still have the old entry, and refuse what is allowed now (Intel SDM Vol. 3,
    /// 5.10.4.3; Arm 101811, section 8). One call flushes once for all of its pages, so nobody has to find out by a fault, as with
    /// [`adds_write`](Tables::adds_write).
    pub(crate) fn change(&mut self, mut turn: Turn<'_, S>, to: To, out: &mut Shootdown<'_, S>) {
        let Some(entries) = self.entries_of(turn.range) else {
            return;
        };
        let slots = turn.slots;
        let mut gone = Pages(0);
        check(
            slots.len() == entries.len(),
            "PAGE: a turn has as many pages",
        );
        for (n, (page, entry)) in slots.iter().zip(entries).enumerate() {
            S::step();
            let old = Pte::<S>::decode(entry.load(Relaxed));
            let Entry::Page(frame, had) = old else {
                continue;
            };
            check(
                page.frame() == Some(frame),
                "PAGE: an entry names another page than the mapping",
            );
            let to = match to {
                To::Gone => None,
                To::ReadOnly if page.is_everybodys() && !wrong!(AForkTakesWriteAway) => Some(had),
                To::ReadOnly => Some(Rights {
                    write: false,
                    ..had
                }),
                To::With(rights) if wrong!(ProtectOpensSharedPages) => Some(rights),
                To::With(rights) => Some(turn.rights_now(rights, page)),
            };
            let new = to.map_or(Entry::Absent, |to| Entry::Page(frame, to));
            if new != old || wrong!(WhatStaysIsFlushed) {
                if let Some(to) = to {
                    turn.notes(page, to)
                }
                entry.store(Pte::<S>::encode(new), Release);
                gone.0 += usize::from(new == Entry::Absent);
                if wrong!(AddedRightDoesntFlush) && to.is_some_and(|to| to.write && !had.write) {
                    continue;
                }
                // Only now, because the last place of the highest block has no user address, and never an entry.
                out.note(page_of(turn.range, n))
            }
        }
        let counts = out.space.layout.counts();
        self.tells(counts);
        counts.has_fewer(gone)
    }
}
/// The page isn't there, or it's another one, or more than the right to write would change: [`adds_write`](Tables::adds_write).
#[derive(Clone, Copy, Debug)]
pub(crate) struct NotOnlyARight;
/// What [`fill`](Tables::fill) may find where it wants to write an entry.
#[derive(Clone, Copy)]
pub(crate) enum Old {
    /// Nothing. Whoever calls it has seen to that.
    Gone,
    /// The entry of the same page. It stays as it is.
    Stays,
}
/// What the entry of a page becomes.
#[derive(Clone, Copy)]
pub(crate) enum To {
    Gone,
    /// The rights of its mapping, or fewer.
    With(Rights),
    /// It may do what it could, but nobody writes through it, unless the page is everybody's.
    ReadOnly,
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
/// Frames for page tables, taken before the lock on the list. What is left over goes back.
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
    pub(crate) fn fill<H: MayAllocate>(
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

/// A shootdown has room for so many pages and for the tables of two blocks. So 64 pages and all that goes with them need one
/// flush, wherever they are.
const ROOM: usize = AT_ONCE + 6;
/// What was changed in the page tables, and what a CPU may still remember of it.
#[must_use = "every CPU has to flush: call `release`"]
pub struct Shootdown<'s, S: Sys> {
    space: &'s Space<S>,
    range: Option<VaRange>,
    /// Out of the tables and out of their mapping. A CPU may still use them. Page tables are among them.
    pages: [PageSlot<S>; ROOM],
    /// Bare: a count of frames.
    used: usize,
    /// All pages of a block, for which the same goes.
    list: Option<List<S>>,
    /// Every CPU has flushed since. But this may be the last one that has the list, and then up to 512 pages go. So it's kept
    /// until nobody waits for that: [`flushed`](Shootdown::flushed).
    flushed: Option<List<S>>,
    /// For a mistake: it has said once that it takes some.
    #[cfg(carrick_planted)]
    has_said_so: bool,
}
impl<'s, S: Sys> Shootdown<'s, S> {
    pub(crate) fn new(space: &'s Space<S>) -> Shootdown<'s, S> {
        Shootdown {
            space,
            range: None,
            pages: [const { PageSlot::empty() }; ROOM],
            used: 0,
            list: None,
            flushed: None,
            #[cfg(carrick_planted)]
            has_said_so: false,
        }
    }
    /// Whether there is room for so many page tables, and for the list of a block.
    pub(crate) fn takes(&self, Missing(n): Missing) -> bool {
        n <= ROOM - self.used && self.list.is_none()
    }
    /// Keeps the list of a block that is gone, with all pages that are still in it, until every CPU has flushed.
    pub(crate) fn keep(&mut self, list: List<S>) {
        if list.is_empty() || wrong!(AListGoesBeforeTheFlush) {
            return;
        }
        check(self.list.is_none(), "there is room for this list");
        self.takes_some();
        self.list = Some(list)
    }
    /// Its first page since the last flush leaves its owner. A flush may take long, and whoever finds no memory meanwhile waits. A long
    /// change gives way between two flushes, and then its CPU has nothing on its way. So it says so each time.
    fn takes_some(&mut self) {
        let is_first = self.used == 0 && self.list.is_none();
        #[cfg(carrick_planted)]
        if is_first && mem::replace(&mut self.has_said_so, true) && wrong!(OnlyTheFirstPieceTells) {
            return;
        }
        if is_first && !wrong!(AnUnmapTellsNobody) {
            gives_soon::<S>()
        }
    }
    /// The list that no CPU uses any more, for whoever has let go of the locks.
    pub(crate) fn flushed(&mut self) -> Option<List<S>> {
        self.flushed.take()
    }
    /// Keeps `page` until every CPU has flushed. Gives it back if there's no room.
    pub(crate) fn add(&mut self, page: PageSlot<S>) -> Result<(), PageSlot<S>> {
        self.takes_some();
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
        if self.range.is_none() {
            self.space.layout.has_changed()
        }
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
    /// The next flush does for these pages too.
    pub(crate) fn flushes(&mut self, pages: VaRange) {
        let last = pages.pages.0.saturating_sub(1);
        for page in [pages.start, page_of(pages, last)] {
            self.note(page)
        }
    }
    /// Whether an entry has changed since the last flush.
    pub(crate) fn has_changes(&self) -> bool {
        self.range.is_some()
    }
    /// Flushes, waits for every CPU, and gives back the pages. After that it's empty, and can be used again.
    /// Nobody waits for a flush while holding a spinlock.
    pub fn release<H: MaySleep>(&mut self, _: &mut At<'_, H>) {
        self.flush()
    }
    /// For the mistakes: it says that every CPU has flushed, and none has. Its pages never come back.
    pub(crate) fn pretend(&mut self) {
        S::count(Count::Flush);
        if self.range.take().is_some() {
            self.space.layout.is_heard()
        }
        self.used = 0;
        for page in &mut self.pages {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            mem::forget(mem::replace(page, PageSlot::empty()))
        }
        #[expect(clippy::mem_forget, reason = "that's the mistake")]
        mem::forget(self.list.take())
    }
    fn flush(&mut self) {
        if let Some(range) = self.range.take() {
            S::count(Count::Flush);
            if wrong!(PagesGoBeforeTheFlush) {
                self.pages = [const { PageSlot::empty() }; ROOM];
                self.list = None
            }
            if !wrong!(ProtectDoesntFlush) {
                S::A::flush(self.space.root(), range).wait()
            }
            self.space.layout.is_heard()
        }
        let used = mem::take(&mut self.used);
        for page in self.pages.iter_mut().take(used) {
            *page = PageSlot::empty()
        }
        if let Some(list) = self.list.take() {
            self.flushed = Some(list)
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
