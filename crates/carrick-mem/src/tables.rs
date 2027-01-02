//! Page tables: a cache of the page maps. Only [`Tables`] writes an entry (PAGE), and only whoever has the space's list alone gets a
//! `&mut Tables`.
#![expect(
    clippy::disallowed_types,
    reason = "an entry's partner is the CPU, which reads it at any time"
)]
use crate::{
    Array, Counted, PageRef, Space, Sys, TakeError, counts,
    frames::{Need, gives_soon},
    list::{List, PageSlot, Turn},
    space::{AT_ONCE, Mapping, page_of},
};
use carrick_arch::{
    Arch, Entry, Flush, Frame, PAGE, Pages, PteFormat, Rights, Told, UserVa, VaRange,
};
use carrick_sync::{At, MayAllocate, MaySleep};
use carrick_wire::{Count, check, index, must, stop, wrong};
use core::{
    mem,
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
    /// So many of them name pages of files.
    files_come: Pages,
    /// The same for page tables.
    tables_come: Pages,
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
            must(
                S::memory().frames.share(first.frame()).ok(),
                "there is room for one more",
            );
        }
        Tables {
            first,
            unpublished: false,
            come: Pages(0),
            files_come: Pages(0),
            tables_come: Pages(0),
        }
    }
    /// Before anybody else can have the list, and before anything goes.
    pub(crate) fn tells(&mut self, counts: &counts::OfASpace) {
        counts.has_more(mem::replace(&mut self.come, Pages(0)));
        counts.has_more_of_files(mem::replace(&mut self.files_come, Pages(0)));
        counts.has_more_tables(mem::replace(&mut self.tables_come, Pages(0)))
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
        let counts = out.space.layout.counts();
        self.tells(counts);
        counts.has_fewer_tables(gone);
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
        S::before_a_look();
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
        mut spare: Option<&mut Spare<S>>,
    ) {
        let left = |spare: &Option<&mut Spare<S>>| spare.as_ref().map_or(0, |spare| spare.left());
        let before = left(&spare);
        let found = self.last_table(turn.range.start, spare.as_deref_mut());
        // None comes back into it.
        self.tables_come.0 += before - left(&spare);
        let table = match found {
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
    /// Which frame the entry names.
    pub(crate) fn frame(&self, va: UserVa) -> Option<Frame> {
        let table = self.last_table(va, None).ok()?;
        match Pte::<S>::decode(entry_in::<S>(table, va, Above::PAGES).load(Acquire)) {
            Entry::Page(frame, _) => Some(frame),
            Entry::Absent | Entry::Table(_) => None,
        }
    }
    /// The same for each page of a turn that has a frame here and no entry yet. Its table is there.
    pub(crate) fn fill_files(
        &mut self,
        turn: VaRange,
        frames: &[Option<Frame>],
        rights: Rights,
        names: &mut counts::InAList,
    ) {
        let mut new = Pages(0);
        for (entry, frame) in self.entries_of(turn).unwrap_or_default().iter().zip(frames) {
            S::step();
            let Some(frame) = *frame else { continue };
            if Pte::<S>::decode(entry.load(Relaxed)) != Entry::Absent {
                continue;
            }
            if rights.execute && !wrong!(AFilesCodeIsntPublished) {
                S::A::publish_code(frame)
            }
            entry.store(Pte::<S>::encode(Entry::Page(frame, rights)), Release);
            new.0 += 1
        }
        names.more_files(new);
        self.files_come.0 += new.0;
        self.come.0 += new.0;
        self.unpublished = true
    }
    /// A page that only the entry names.
    pub(crate) fn fill_a_files(
        &mut self,
        page: UserVa,
        frame: Frame,
        rights: Rights,
        names: &mut counts::InAList,
        spare: &mut Spare<S>,
    ) {
        let before = spare.left();
        let table = must(self.last_table(page, Some(spare)).ok(), "it has its tables");
        self.tables_come.0 += before - spare.left();
        let entry = entry_in::<S>(table, page, Above::PAGES);
        S::step();
        check(
            Pte::<S>::decode(entry.load(Relaxed)) == Entry::Absent,
            "PAGE: an entry goes from one page to another",
        );
        if rights.execute && !wrong!(AFilesCodeIsntPublished) {
            S::A::publish_code(frame)
        }
        entry.store(Pte::<S>::encode(Entry::Page(frame, rights)), Release);
        names.more_files(Pages(1));
        self.files_come.0 += 1;
        self.come.0 += 1;
        self.unpublished = true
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
        let (mut gone, mut files_gone) = (Pages(0), Pages(0));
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
            // It stands in no list: only its entry says that it's there.
            let is_a_files = page.frame().is_none();
            check(
                page.frame() == Some(frame) || is_a_files && turn.names.files() > Pages(0),
                "PAGE: an entry names another page than the mapping",
            );
            let to = match to {
                To::Gone => None,
                To::ReadOnly if is_a_files => Some(had),
                To::With(_, rights) if is_a_files => {
                    if rights.execute && !had.execute && !wrong!(AFilesCodeIsntPublished) {
                        S::A::publish_code(frame)
                    }
                    Some(rights)
                }
                To::ReadOnly if page.is_everybodys() && !wrong!(AForkTakesWriteAway) => Some(had),
                To::ReadOnly => Some(Rights {
                    write: false,
                    ..had
                }),
                To::With(rights, _) if wrong!(ProtectOpensSharedPages) => Some(rights),
                To::With(rights, _) => Some(turn.rights_now(rights, page)),
            };
            let new = to.map_or(Entry::Absent, |to| Entry::Page(frame, to));
            if new != old || wrong!(WhatStaysIsFlushed) {
                if let Some(to) = to
                    && !is_a_files
                {
                    turn.notes(page, to)
                }
                entry.store(Pte::<S>::encode(new), Release);
                if is_a_files && new == Entry::Absent {
                    files_gone.0 += 1
                }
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
        counts.has_fewer(gone);
        turn.names.fewer_files(files_gone);
        if !wrong!(AFilesPagesCountForever) {
            counts.has_fewer_of_files(files_gone)
        }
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
    /// The rights of its mapping, or fewer. And what a file's own page may have there: [`Mapped::of_the_files`](crate::Mapped::of_the_files).
    With(Rights, Rights),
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
        need: Need,
    ) -> Result<(), TakeError> {
        self.0
            .reserve_as(at, n.saturating_sub(self.0.len()), need)?;
        while self.0.len() < n {
            check(
                self.0.push(S::memory().frames.take_as(at, need)?).is_ok(),
                "there is room for all of them",
            )
        }
        Ok(())
    }
}

/// A shootdown has room for so many pages and for the tables of two blocks. So 64 pages and all that goes with them need one
/// flush, wherever they are.
const ROOM: usize = AT_ONCE + 6;
/// The tables of one block, from its last one up.
type OneBlocks<S> = [PageSlot<S>; Above::TABLES.len()];
/// What was changed in the page tables, and what a CPU may still remember of it.
///
/// It lies in the frame of whoever makes it, and most of it is the places for pages. So each maker says how many it needs. Whoever gets
/// one doesn't ask, and has the same code for all of them: `P` is a slice there.
#[must_use = "every CPU has to flush: call `release`"]
pub struct Shootdown<'s, S: Sys, P: AsMut<[PageSlot<S>]> + ?Sized = [PageSlot<S>]> {
    space: &'s Space<S>,
    range: Option<VaRange>,
    /// Bare: a count of frames.
    used: usize,
    /// All pages of a block, for which the same goes.
    list: Option<List<S>>,
    /// Mappings of files, for which the same goes: nobody else may keep those pages.
    mappings: [Option<Mapping<S>>; 2],
    /// Every CPU has flushed since. But this may be the last one that has the list, and then up to 512 pages go. So it's kept
    /// until nobody waits for that: [`flushed`](Shootdown::flushed).
    flushed: Option<List<S>>,
    /// For a mistake: it has said once that it takes some.
    #[cfg(carrick_planted)]
    has_said_so: bool,
    /// Out of the tables and out of their mapping. A CPU may still use them. Page tables are among them.
    pages: P,
}
impl<'s, S: Sys> Shootdown<'s, S, [PageSlot<S>; ROOM]> {
    /// For a turn of pages, and all that goes with them.
    pub(crate) fn new(space: &'s Space<S>) -> Self {
        Shootdown::with_room(space, [const { PageSlot::empty() }; ROOM])
    }
}
impl<'s, S: Sys> Shootdown<'s, S, OneBlocks<S>> {
    /// For a block without a page: only its tables go.
    pub(crate) fn of_an_empty_block(space: &'s Space<S>) -> Self {
        Shootdown::with_room(space, [const { PageSlot::empty() }; _])
    }
}
impl<'s, S: Sys> Shootdown<'s, S, [PageSlot<S>; 0]> {
    /// For entries alone: nothing goes back before the flush.
    pub(crate) fn of_entries(space: &'s Space<S>) -> Self {
        Shootdown::with_room(space, [])
    }
}
impl<'s, S: Sys, P: AsMut<[PageSlot<S>]>> Shootdown<'s, S, P> {
    fn with_room(space: &'s Space<S>, pages: P) -> Self {
        Shootdown {
            space,
            range: None,
            used: 0,
            list: None,
            mappings: [None, None],
            flushed: None,
            #[cfg(carrick_planted)]
            has_said_so: false,
            pages,
        }
    }
}
impl<S: Sys, P: AsMut<[PageSlot<S>]> + ?Sized> Shootdown<'_, S, P> {
    /// Whether there is room for so many page tables, and for the list of a block.
    pub(crate) fn takes(&mut self, Missing(n): Missing) -> bool {
        n <= self.pages.as_mut().len() - self.used && self.list.is_none()
    }
    /// Keeps a file until every CPU has flushed. Its mapping is gone, and its entries are. If there is no place left, they flush now.
    pub(crate) fn keep_mapping<H: MaySleep>(&mut self, at: &mut At<'_, H>, mapping: Mapping<S>) {
        if self.mappings.iter().all(Option::is_some) {
            self.release(at)
        }
        let place = self.mappings.iter_mut().find(|place| place.is_none());
        *must(place, "a flush leaves none") = Some(mapping)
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
        match self.pages.as_mut().get_mut(self.used) {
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
        for page in self.pages.as_mut() {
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
                self.pages.as_mut().fill_with(PageSlot::empty);
                self.list = None
            }
            if !wrong!(ProtectDoesntFlush) {
                let asked = S::A::flush(self.space.root(), range);
                if wrong!(PagesGoDuringTheFlush) {
                    self.pages.as_mut().fill_with(PageSlot::empty);
                    self.list = None
                }
                S::count(Count::FlushAsked);
                asked.wait()
            }
            self.space.layout.is_heard()
        }
        self.mappings = [None, None];
        let used = mem::take(&mut self.used);
        for page in self.pages.as_mut().iter_mut().take(used) {
            *page = PageSlot::empty()
        }
        if let Some(list) = self.list.take() {
            self.flushed = Some(list)
        }
    }
}
impl<S: Sys, P: AsMut<[PageSlot<S>]> + ?Sized> Drop for Shootdown<'_, S, P> {
    fn drop(&mut self) {
        if cfg!(debug_assertions) {
            check(self.range.is_none(), "PAGE: nobody released a shootdown");
        }
        self.flush()
    }
}
