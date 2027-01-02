//! A file in memory gets shorter while programs have it mapped (#5439). These scenarios came before the code: they say whether its plan can
//! stand.
//!
//! The file, the memories and what a CPU remembers are sketches with only what these scenarios need. The locks are the kernel's own, at the
//! levels that the plan gives them. These are its rules:
//!
//! 1. A file's length and its pages have one owner and one short lock. Whoever makes the file longer or shorter, or writes to it, has its
//!    turn until all is over.
//! 2. A touch asks the file in the same hold of its memory's list in which the entry goes in. It may bring the page beside it too, and asks for the
//!    end there as well.
//! 3. A page of the file stands in no memory's list, only in page tables. So nobody but the file keeps it, and whoever takes a mapping
//!    away flushes before he lets go of the file.
//! 4. A cut first sets the length, in one hold with the look that may refuse it. From then on nobody finds a page behind it. If somebody has the
//!    file mapped, it goes over all memories, from the newest to the oldest, and has the `change` of each while it clears what is behind the end
//!    and flushes. Only then it takes the pages out of the file and lets them go, and only then the turn.
//! 5. A page that a program has changed in a private mapping is a copy in its memory's list. A cut takes those away too.
//! 6. A fork hands on mappings and copies, and no entry. The child is in the list of all memories before the fork asks each file for its length, and
//!    the fork asks before it lets go of its parent's `change`. What is behind the end goes.
//! 7. Whoever has the turn may wait for the `change` of a memory: a cut goes to each, and a writer copies from its own program's. So nobody who has
//!    a `change` ever wants a turn. The levels of the locks refuse that at the build.
//! 8. Whoever makes a file longer first clears the rest of its last page. A program may have written there.
//! 9. A write brings its page before it has any bytes. If none come, it takes that out again, but not if somebody has the file mapped: a program may
//!    have found the page by then, and written there.
//! 10. A mapping keeps its open file, and others may keep the same one. Whatever that has to do at its end comes outside of its file's turn. A cut
//!     may be the last who keeps a memory, if the program ends during the walk. Then that memory ends once the turn is over, or whoever waits for
//!     the turn waits for that too.
//!
//! **What must never happen:** a program uses a page that has gone, or it finds what was cut after the cut is over. Each use of a page here asks for
//! both, so every scenario does.
//!
//! **What this leaves out.** A file has two pages, and a page two halves. A memory has two places. Memory never runs out, and nobody is killed
//! while he waits. Nobody writes to a copy after a fork, so nothing copies it again. A move of a mapping, a fork and an end of a mapping
//! are one hold here. The kernel's own have several, and `carrick-mem` has its tests. There are two CPUs,
//! and what one remembers goes with a flush, however long it takes to get there. Loom switches threads by force as often as each line says.
use super::platform::{Loom, Seat, World, cpu, go, join, top, whole};
use carrick_sync::{
    At, ChangeL, Current, HeapL, Law, LayoutL, Level, Locked, MaySleep, Mutex, PagesL, RwMutex,
    SizeL, Until, Word,
};
use carrick_wire::wrong;
use loom::{
    sync::{Mutex as ByStep, MutexGuard},
    thread::{self, ThreadId},
};
use std::{
    sync::{Arc, Mutex as Noted, Weak},
    vec::Vec,
};

scenarios! {
    a_touch_beside_a_cut = a_touch::<SHIPS>, Some(3), Some(3);
    a_neighbour_beside_a_cut = a_neighbour::<SHIPS>, Some(3), Some(3);
    a_private_write_beside_a_cut = a_private_write::<SHIPS>, Some(3), Some(3);
    a_private_write_beside_another_thread = a_private_write_for_two::<SHIPS>, Some(3), Some(3);
    somebody_makes_it_longer_after_a_cut = longer_beside_a_cut::<SHIPS>, Some(3), Some(3);
    a_fork_with_a_copy_beside_a_cut = a_fork_with_a_copy::<SHIPS>, Some(3), Some(3);
    a_fork_that_shares_beside_a_cut = a_fork_that_shares::<SHIPS>, Some(3), Some(3);
    a_new_mapping_beside_a_cut = a_new_mapping::<SHIPS>, Some(3), Some(3);
    a_new_mapping_beside_a_cut_that_may_be_refused = a_refusal::<SHIPS>, Some(3), Some(3);
    a_move_beside_a_cut = a_move::<SHIPS>, Some(3), Some(3);
    the_last_mapping_goes_beside_a_touch = the_last_mapping_goes::<SHIPS>, Some(3), Some(3);
    the_last_mapping_goes_beside_a_cut = the_last_mapping_beside_a_cut::<SHIPS>, Some(3), Some(3);
    a_program_ends_beside_a_touch = a_program_ends::<SHIPS>, Some(3), Some(3);
    a_cut_into_a_page_beside_a_reader = the_middle_of_a_page::<SHIPS>, Some(3), Some(3);
    a_program_writes_behind_the_end = behind_the_end::<SHIPS>, Some(3), Some(3);
    a_write_from_a_mapping_beside_a_change = a_write_from_a_mapping::<SHIPS>, Some(3), Some(3);
    a_read_beside_a_cut = a_read::<SHIPS>, Some(3), Some(3);
    two_writes_at_the_end = two_writes::<SHIPS>, Some(3), Some(3);
    a_read_beside_a_write_at_the_end = a_read_beside_a_write::<SHIPS>, Some(3), Some(3);
    a_write_of_nothing_beside_a_touch = a_write_of_nothing::<SHIPS>, Some(3), Some(3);
    a_write_of_nothing_beside_a_new_mapping = a_write_of_nothing_first::<SHIPS>, Some(3), Some(3);
    a_program_ends_beside_a_cut = the_last_who_keeps_a_memory::<SHIPS>, Some(3), Some(3);
}

/// What half a page has in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Has {
    Zeros,
    /// It stays in front of each cut here.
    First,
    /// Each cut here takes it away.
    Old,
    /// Somebody has written it with a call.
    Written(Cpu),
    /// A program has stored it in its mapping.
    Stored,
}

// ---- pages --------------------------------------------------------------------------------------

/// Bare: which page of all that there ever were. None comes twice.
type FrameNr = usize;
/// What is true, whoever knows it. Its lock is loom's: so loom sees each use of a page, and tries it before and after whatever else is done with one.
#[derive(Default)]
struct Truth {
    pages: Vec<OnePage>,
    /// From now on nobody may find `Has::Old` in a mapping.
    cut_is_over: bool,
}
struct OnePage {
    halves: [Has; 2],
    has_gone: bool,
}
#[derive(Clone, Default)]
struct Ram(Arc<ByStep<Truth>>);
impl Ram {
    fn truth(&self) -> MutexGuard<'_, Truth> {
        self.0.lock().unwrap()
    }
    fn new_page(&self, halves: [Has; 2]) -> Arc<Page> {
        let mut truth = self.truth();
        truth.pages.push(OnePage {
            halves,
            has_gone: false,
        });
        let nr = truth.pages.len() - 1;
        let ram = self.clone();
        Arc::new(Page { nr, ram })
    }
    fn halves(&self, nr: FrameNr) -> [Has; 2] {
        let truth = self.truth();
        let page = &truth.pages[nr];
        assert!(!page.has_gone, "somebody uses a page that has gone");
        page.halves
    }
    fn write(&self, nr: FrameNr, half: usize, what: Has) {
        self.halves(nr);
        self.truth().pages[nr].halves[half] = what
    }
    /// A program looks at its memory.
    fn a_program_reads(&self, nr: FrameNr) -> [Has; 2] {
        let halves = self.halves(nr);
        let is_late = self.truth().cut_is_over && halves.contains(&Has::Old);
        assert!(!is_late, "a program finds what was cut");
        halves
    }
    /// Only one that takes the whole page counts.
    fn cut_is_over(&self, len: Halves) {
        self.truth().cut_is_over |= len <= ONE_PAGE
    }
}
/// It goes when nobody keeps it any more.
struct Page {
    nr: FrameNr,
    ram: Ram,
}
impl Drop for Page {
    fn drop(&mut self) {
        self.ram.truth().pages[self.nr].has_gone = true
    }
}

// ---- the file -----------------------------------------------------------------------------------

/// Bare: how many halves of a page.
type Halves = usize;
const PAGES: usize = 2;
const WHOLE: Halves = 2 * PAGES;

struct Data {
    len: Halves,
    pages: [Option<Arc<Page>>; PAGES],
    /// Bare: how many mappings there are.
    mapped: u32,
}
impl Law for Data {
    /// Nobody waits for a file's data.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Data {
    /// `None` if it's behind the end.
    fn page(&mut self, n: usize, ram: &Ram) -> Option<&Arc<Page>> {
        let is_there = n * 2 < self.len;
        is_there.then(|| &*self.pages[n].get_or_insert_with(|| ram.new_page([Has::Zeros; 2])))
    }
    /// The rest of the page in which the file ends.
    fn clears_the_rest(&self, ram: &Ram) {
        if self.len % 2 == 1
            && let Some(page) = &self.pages[self.len / 2]
        {
            ram.write(page.nr, 1, Has::Zeros)
        }
    }
}
struct File<const SHIPS: bool> {
    /// Whose turn it is to change the length.
    turn: Mutex<(), SizeL, Loom<SHIPS>>,
    /// Who has the turn. Only for the check at the end of an open file, so loom needn't see it.
    whose: Noted<Option<ThreadId>>,
    data: Locked<Data, PagesL, Loom<SHIPS>>,
}
impl<const SHIPS: bool> File<SHIPS> {
    fn is_mapped(&self) -> bool {
        self.data.with(&mut top(), |data, _| data.mapped > 0)
    }
    fn is_behind_the_end(&self, n: usize) -> bool {
        self.data.with(&mut top(), |data, _| n * 2 >= data.len)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Shared,
    Private,
}
/// What somebody has opened. It ends with the last one who keeps it.
struct Open<const SHIPS: bool> {
    file: Arc<File<SHIPS>>,
}
impl<const SHIPS: bool> Drop for Open<SHIPS> {
    fn drop(&mut self) {
        // If a scenario has failed already, it says that.
        if !std::thread::panicking() {
            let whose = *self.file.whose.lock().unwrap();
            assert!(
                whose != Some(thread::current().id()),
                "an open file ends inside of its file's turn"
            )
        }
    }
}
/// One page of a file, at one place of a memory. The file counts it as long as it's there.
struct Mapping<const SHIPS: bool> {
    file: Arc<File<SHIPS>>,
    keeps: Arc<Open<SHIPS>>,
    n: usize,
    kind: Kind,
}
impl<const SHIPS: bool> Mapping<SHIPS> {
    /// Nobody else keeps its open file: whoever has opened it has closed it.
    fn new(file: &Arc<File<SHIPS>>, n: usize, kind: Kind) -> Self {
        let file = file.clone();
        Self::of(&Arc::new(Open { file }), n, kind)
    }
    fn of(keeps: &Arc<Open<SHIPS>>, n: usize, kind: Kind) -> Self {
        let (file, keeps) = (keeps.file.clone(), keeps.clone());
        file.data.with(&mut top(), |data, _| data.mapped += 1);
        Mapping {
            file,
            keeps,
            n,
            kind,
        }
    }
    /// For a child, or for another place.
    fn one_more(&self) -> Self {
        Self::of(&self.keeps, self.n, self.kind)
    }
}
impl<const SHIPS: bool> Drop for Mapping<SHIPS> {
    fn drop(&mut self) {
        (self.file.data).with(&mut top(), |data, _| data.mapped -= 1)
    }
}
/// What a personality wants of a cut.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Look {
    LetsAll,
    RefusesAMappedOne,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Refused;

// ---- memories -----------------------------------------------------------------------------------

const PLACES: usize = 2;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Entry {
    page: FrameNr,
    may_write: bool,
}
struct Layout<const SHIPS: bool> {
    mappings: [Option<Mapping<SHIPS>>; PLACES],
    /// The memory's own list. No page of a file is in it, only copies.
    copies: [Option<Arc<Page>>; PLACES],
}
struct Memory<const SHIPS: bool> {
    /// Bare: a newer one has a higher number.
    nr: u32,
    /// These run in it.
    cpus: Vec<Cpu>,
    change: Mutex<(), ChangeL, Loom<SHIPS>>,
    layout: RwMutex<Layout<SHIPS>, LayoutL, Loom<SHIPS>>,
    /// The page table. A CPU reads it without any lock, and only in the step in which it remembers what it has read: so a flush waits for it.
    entries: ByStep<Knows>,
}
impl<const SHIPS: bool> Memory<SHIPS> {
    fn entries(&self) -> MutexGuard<'_, Knows> {
        self.entries.lock().unwrap()
    }
}
/// Every memory that is there. It keeps none.
#[derive(Default)]
struct All<const SHIPS: bool> {
    last: u32,
    all: Vec<(u32, Weak<Memory<SHIPS>>)>,
}
impl<const SHIPS: bool> Law for All<SHIPS> {
    /// Nobody waits for a memory to come or go.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Each thread here is a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cpu {
    A,
    B,
}
const CPUS: usize = 2;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Does {
    Reads,
    /// `Has::Stored`, into the second half.
    Stores,
}
/// Why a program can't go on where it wanted to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    NothingIsMapped,
    BehindTheEnd,
}
type Knows = [Option<Entry>; PLACES];

struct Machine<const SHIPS: bool> {
    ram: Ram,
    all: Locked<All<SHIPS>, HeapL, Loom<SHIPS>>,
    /// What each CPU remembers of a page table.
    know: [ByStep<Knows>; CPUS],
    words: [Word<Loom<SHIPS>>; CPUS],
    _clocks: Arc<World<SHIPS>>,
}
impl<const SHIPS: bool> Machine<SHIPS> {
    fn new() -> Arc<Self> {
        Arc::new(Machine {
            ram: Ram::default(),
            all: Locked::new(All::default()),
            know: [(); CPUS].map(|_| ByStep::new([None; PLACES])),
            words: [(); CPUS].map(|_| Word::new(Seat::new())),
            _clocks: World::new(),
        })
    }
    fn me(&self, cpu: Cpu) -> Current<'_, Loom<SHIPS>> {
        // SAFETY: each thread here has its own.
        unsafe { Current::new(&self.words[cpu as usize]) }
    }
    /// A file with its first page in front of each cut, and its second one behind it.
    fn file(&self, len: Halves) -> Arc<File<SHIPS>> {
        let second = (len > 2).then(|| {
            let last = if len == WHOLE { Has::Old } else { Has::Zeros };
            self.ram.new_page([Has::Old, last])
        });
        let first = self.ram.new_page([Has::First; 2]);
        self.a_file_of(len, [Some(first), second])
    }
    /// It is as long as the other one, and nobody has touched its second page yet.
    fn file_with_a_hole(&self) -> Arc<File<SHIPS>> {
        let first = self.ram.new_page([Has::First; 2]);
        self.a_file_of(WHOLE, [Some(first), None])
    }
    fn a_file_of(&self, len: Halves, pages: [Option<Arc<Page>>; PAGES]) -> Arc<File<SHIPS>> {
        Arc::new(File {
            turn: Mutex::new(()),
            whose: Noted::new(None),
            data: Locked::new(Data {
                len,
                pages,
                mapped: 0,
            }),
        })
    }
    /// It isn't in the list yet.
    fn a_memory(&self, cpus: &[Cpu]) -> Arc<Memory<SHIPS>> {
        let nr = self.all.with(&mut top(), |all, _| {
            all.last += 1;
            all.last
        });
        Arc::new(Memory {
            nr,
            cpus: cpus.to_vec(),
            change: Mutex::new(()),
            layout: RwMutex::new(Layout {
                mappings: [const { None }; PLACES],
                copies: [const { None }; PLACES],
            }),
            entries: ByStep::new([None; PLACES]),
        })
    }
    fn is_there(&self, memory: &Arc<Memory<SHIPS>>) {
        let its = (memory.nr, Arc::downgrade(memory));
        self.all.with(&mut top(), |all, _| all.all.push(its))
    }
    fn memory(&self, cpus: &[Cpu]) -> Arc<Memory<SHIPS>> {
        let new = self.a_memory(cpus);
        self.is_there(&new);
        new
    }
    /// The next one that is older than `than`.
    fn older(&self, than: u32) -> Option<Arc<Memory<SHIPS>>> {
        self.all.with(&mut top(), |all, _| {
            let older = all.all.iter().filter(|(nr, _)| *nr < than);
            let live = older.filter_map(|(nr, memory)| Some((nr, memory.upgrade()?)));
            live.max_by_key(|(nr, _)| **nr).map(|(_, memory)| memory)
        })
    }

    // ---- what a memory does ---------------------------------------------------------------------

    /// No CPU remembers what was at this place.
    fn flushes(&self, memory: &Memory<SHIPS>, place: usize) {
        for cpu in &memory.cpus {
            self.know[*cpu as usize].lock().unwrap()[place] = None
        }
    }
    /// The entry goes, and every CPU has heard of it.
    fn clears(&self, memory: &Memory<SHIPS>, place: usize) {
        memory.entries()[place] = None;
        self.flushes(memory, place)
    }
    fn maps(
        &self,
        cpu: Cpu,
        memory: &Memory<SHIPS>,
        place: usize,
        file: &Arc<File<SHIPS>>,
        (n, kind): (usize, Kind),
    ) {
        let me = self.me(cpu);
        memory.change.with_prompt(&mut top(), &me, |(), at| {
            let new = Mapping::new(file, n, kind);
            (memory.layout).write(at, &me, |layout, _| layout.mappings[place] = Some(new))
        })
    }
    /// One more like the one that is there, as mremap(2) makes it of an old length of 0. Both keep one open file.
    fn maps_again(&self, cpu: Cpu, memory: &Memory<SHIPS>, from: usize, to: usize) {
        let me = self.me(cpu);
        memory.change.with_prompt(&mut top(), &me, |(), at| {
            memory.layout.write(at, &me, |layout, _| {
                layout.mappings[to] = layout.mappings[from].as_ref().map(Mapping::one_more)
            })
        })
    }
    /// What it had there goes after the flush.
    fn unmaps(&self, cpu: Cpu, memory: &Memory<SHIPS>, place: usize) {
        let me = self.me(cpu);
        memory.change.with_prompt(&mut top(), &me, |(), at| {
            if wrong!(AChangeWantsTheTurn) {
                let its = |layout: &mut Layout<SHIPS>| {
                    let mapping = layout.mappings[place].as_ref();
                    mapping.map(|mapping| mapping.file.clone())
                };
                let file = memory.layout.write(at, &me, |layout, _| its(layout));
                file.iter()
                    .for_each(|file| self.has_the_turn(cpu, file, || ()))
            }
            let gone = memory.layout.write(at, &me, |layout, _| {
                let mut gone = Some((layout.mappings[place].take(), layout.copies[place].take()));
                if wrong!(AFileGoesBeforeTheFlush) {
                    gone = None
                }
                self.clears(memory, place);
                gone
            });
            drop(gone)
        })
    }
    /// The program that runs on this CPU ends. The last one takes the memory with it, and by then no CPU remembers anything of it.
    fn ends(&self, cpu: Cpu, memory: Arc<Memory<SHIPS>>) {
        if wrong!(AnEndForgetsWhoIsThere) {
            let gone = (memory.layout).write(&mut top(), &self.me(cpu), |layout, _| {
                layout.mappings.each_mut().map(Option::take)
            });
            drop(gone)
        }
        *self.know[cpu as usize].lock().unwrap() = [None; PLACES];
        // So loom sees that it counts who is last.
        drop(self.ram.truth());
        drop(memory)
    }
    /// A mapping goes from one place to the other, with what it has.
    fn moves(&self, cpu: Cpu, memory: &Memory<SHIPS>, from: usize, to: usize) {
        let me = self.me(cpu);
        memory.change.with_prompt(&mut top(), &me, |(), at| {
            memory.layout.write(at, &me, |layout, _| {
                if !wrong!(AMoveLeavesTheOldEntry) {
                    self.clears(memory, from)
                }
                layout.mappings.swap(from, to);
                layout.copies.swap(from, to)
            })
        })
    }
    fn forks(&self, cpu: Cpu, parent: &Memory<SHIPS>, of_the_child: &[Cpu]) -> Arc<Memory<SHIPS>> {
        let me = self.me(cpu);
        let child = self.a_memory(of_the_child);
        parent.change.with_prompt(&mut top(), &me, |(), at| {
            let is_late = wrong!(AChildIsntThereYet);
            if !is_late {
                self.is_there(&child)
            }
            let (theirs, entries) = parent.layout.write(at, &me, |layout, _| {
                let its = |it: &Option<Mapping<SHIPS>>| it.as_ref().map(Mapping::one_more);
                let theirs = Layout {
                    mappings: layout.mappings.each_ref().map(its),
                    copies: layout.copies.clone(),
                };
                (theirs, *parent.entries())
            });
            (child.layout).write(at, &me, |layout, _| *layout = theirs);
            if wrong!(AForkHandsOnEntries) {
                *child.entries() = entries
            }
            if ![wrong!(AForkDoesntAsk), wrong!(AForkAsksTooLate)].contains(&true) {
                self.forgets_what_was_cut(at, &me, &child)
            }
            if is_late {
                self.is_there(&child)
            }
        });
        if wrong!(AForkAsksTooLate) {
            self.forgets_what_was_cut(&mut top(), &me, &child)
        }
        child
    }
    /// The end of a fork. Nobody runs in the child yet, so nobody flushes.
    fn forgets_what_was_cut<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, Loom<SHIPS>>,
        child: &Memory<SHIPS>,
    ) {
        let gone = child.layout.write(at, me, |layout, _| {
            let Layout { mappings, copies } = layout;
            let each = mappings.iter().zip(copies);
            let gone = each.map(|(mapping, copy)| {
                let mapping = mapping.as_ref()?;
                copy.take_if(|_| mapping.file.is_behind_the_end(mapping.n))
            });
            gone.collect::<Vec<_>>()
        });
        drop(gone)
    }
    /// A program uses its memory. It comes in as often as there's no entry.
    fn uses(
        &self,
        cpu: Cpu,
        memory: &Memory<SHIPS>,
        place: usize,
        does: Does,
    ) -> Result<[Has; 2], Fault> {
        assert!(memory.cpus.contains(&cpu), "it runs somewhere else");
        loop {
            {
                let mut knows = self.know[cpu as usize].lock().unwrap();
                let does_for = |entry: &Entry| entry.may_write || does == Does::Reads;
                // It looks at the page table once more before it refuses.
                let its = knows[place].filter(does_for);
                let entry = its.or_else(|| memory.entries()[place].filter(does_for));
                if let Some(entry) = entry {
                    knows[place] = Some(entry);
                    if does == Does::Stores {
                        self.ram.write(entry.page, 1, Has::Stored)
                    }
                    return Ok(self.ram.a_program_reads(entry.page));
                }
            }
            self.brings(cpu, memory, place, does)?
        }
    }
    /// The page is there after this, and its entry.
    fn brings(
        &self,
        cpu: Cpu,
        memory: &Memory<SHIPS>,
        place: usize,
        does: Does,
    ) -> Result<(), Fault> {
        let me = self.me(cpu);
        let finds = |layout: &mut Layout<SHIPS>| {
            let mapping = layout.mappings[place].as_ref();
            let Mapping { file, n, kind, .. } = mapping.ok_or(Fault::NothingIsMapped)?;
            if let Some(copy) = &layout.copies[place] {
                let (page, may_write) = (copy.nr, true);
                return Ok(Entry { page, may_write });
            }
            let its = file.data.with(&mut top(), |data, _| {
                let its = data.page(*n, &self.ram);
                its.map(|page| page.nr).ok_or(Fault::BehindTheEnd)
            })?;
            Ok(match (kind, does) {
                (Kind::Shared, _) => Entry {
                    page: its,
                    may_write: true,
                },
                (Kind::Private, Does::Reads) => Entry {
                    page: its,
                    may_write: false,
                },
                (Kind::Private, Does::Stores) => {
                    // It may be behind the end by now. But a cut comes to this memory before the page goes.
                    let copy = self.ram.new_page(self.ram.halves(its));
                    let page = copy.nr;
                    layout.copies[place] = Some(copy);
                    if !wrong!(AWriteLeavesTheFilesPage) {
                        self.clears(memory, place)
                    }
                    let may_write = true;
                    Entry { page, may_write }
                }
            })
        };
        let goes_in = |entry| memory.entries()[place] = Some(entry);
        if wrong!(AnEntryGoesInLater) {
            let entry = (memory.layout).write(&mut top(), &me, |layout, _| finds(layout))?;
            (memory.layout).write(&mut top(), &me, |_, _| goes_in(entry));
            return Ok(());
        }
        (memory.layout).write(&mut top(), &me, |layout, _| {
            finds(layout).map(goes_in)?;
            self.brings_the_next(memory, layout, place);
            Ok(())
        })
    }
    /// The file's next page, if that is there and has the place behind this one. While a cut goes on, a page behind the end is still in the file. The cut
    /// may have been at this memory already, so nobody would take its entry out again.
    fn brings_the_next(&self, memory: &Memory<SHIPS>, layout: &Layout<SHIPS>, place: usize) {
        let at = |place: usize| layout.mappings.get(place).and_then(Option::as_ref);
        let (Some(this), Some(next)) = (at(place), at(place + 1)) else {
            return;
        };
        let goes_on = Arc::ptr_eq(&this.file, &next.file) && this.n + 1 == next.n;
        if !goes_on || [this.kind, next.kind] != [Kind::Shared; 2] {
            return;
        }
        let its = next.file.data.with(&mut top(), |data, _| {
            let is_there = next.n * 2 < data.len || wrong!(ANeighbourDoesntAsk);
            let page = data.pages[next.n].as_ref().filter(|_| is_there);
            page.map(|page| page.nr)
        });
        if let Some(page) = its {
            let may_write = true;
            memory.entries()[place + 1] = Some(Entry { page, may_write })
        }
    }

    // ---- what a file does -----------------------------------------------------------------------

    fn has_the_turn<R>(&self, cpu: Cpu, file: &File<SHIPS>, f: impl FnOnce() -> R) -> R {
        let done = (file.turn).with(&mut top(), &self.me(cpu), Until::default(), |(), _| {
            *file.whose.lock().unwrap() = Some(thread::current().id());
            let done = f();
            *file.whose.lock().unwrap() = None;
            done
        });
        done.unwrap_or_else(|_| unreachable!("nobody is killed here"))
    }
    fn cuts(&self, cpu: Cpu, file: &File<SHIPS>, len: Halves, look: Look) -> Result<(), Refused> {
        let refuses = |is_mapped: bool| is_mapped && look == Look::RefusesAMappedOne;
        let takes_them_out = || {
            let gone = file.data.with(&mut top(), |data, _| {
                let behind = data.pages.iter_mut().skip(len.div_ceil(2));
                behind.filter_map(Option::take).collect::<Vec<_>>()
            });
            drop(gone)
        };
        let mut ends = Vec::new();
        let mut goes = |is_mapped: bool| {
            if wrong!(ThePagesGoBeforeTheFlush) {
                takes_them_out()
            }
            if is_mapped && !wrong!(ACutStaysInTheFile) {
                ends = self.goes_over_all(cpu, file, len)
            }
            takes_them_out()
        };
        let rest = self.has_the_turn(cpu, file, || {
            if wrong!(TheLookComesBefore) && refuses(file.is_mapped()) {
                return Err(Refused);
            }
            let is_mapped = file.data.with(&mut top(), |data, _| {
                let is_mapped = data.mapped > 0;
                let comes_too_late = refuses(is_mapped) && wrong!(TheLookComesBefore);
                assert!(!comes_too_late, "it's cut, and somebody has it mapped");
                if refuses(is_mapped) {
                    return Err(Refused);
                }
                data.len = len;
                if !wrong!(ACutLeavesTheRest) {
                    data.clears_the_rest(&self.ram)
                }
                Ok(is_mapped)
            })?;
            if wrong!(TheTurnGoesBeforeTheFlush) {
                return Ok(Some(is_mapped));
            }
            goes(is_mapped);
            self.ram.cut_is_over(len);
            Ok(None)
        })?;
        if let Some(is_mapped) = rest {
            goes(is_mapped);
            self.ram.cut_is_over(len)
        }
        drop(ends);
        Ok(())
    }
    /// From the newest to the oldest. What comes back are those that nobody else keeps any more. They end once the turn is over.
    fn goes_over_all(&self, cpu: Cpu, file: &File<SHIPS>, len: Halves) -> Vec<Memory<SHIPS>> {
        let me = self.me(cpu);
        let mut last = u32::MAX;
        let mut ends = Vec::new();
        while let Some(memory) = self.older(last) {
            last = memory.nr;
            if wrong!(TheWalkLetsAMovePass) {
                self.goes_over_one(&mut top(), &me, &memory, (file, len));
            } else {
                (memory.change).with_prompt(&mut top(), &me, |(), at| {
                    self.goes_over_one(at, &me, &memory, (file, len))
                })
            }
            // So loom sees that it counts who is last.
            drop(self.ram.truth());
            let was_last = Arc::into_inner(memory);
            ends.extend(was_last.filter(|_| !wrong!(ACutEndsAMemory)))
        }
        ends
    }
    /// One place in each hold.
    fn goes_over_one<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, Loom<SHIPS>>,
        memory: &Memory<SHIPS>,
        (file, len): (&File<SHIPS>, Halves),
    ) {
        for place in 0..PLACES {
            let gone = memory.layout.write(at, me, |layout, _| {
                let its = layout.mappings[place].as_ref()?;
                let is_behind = std::ptr::eq(&raw const *its.file, file) && its.n * 2 >= len;
                if !is_behind {
                    return None;
                }
                let copy = layout.copies[place].take_if(|_| !wrong!(ACopyComesBack));
                self.clears(memory, place);
                copy
            });
            drop(gone)
        }
    }
    /// There are zeros between the old end and the new one. If somebody has cut it before, that is over now.
    fn makes_longer(&self, cpu: Cpu, file: &File<SHIPS>, len: Halves) {
        self.has_the_turn(cpu, file, || {
            file.data.with(&mut top(), |data, _| {
                if data.len >= len {
                    return;
                }
                if !wrong!(TheOldRestStays) {
                    data.clears_the_rest(&self.ram)
                }
                self.ram.cut_is_over(data.len);
                data.len = len
            })
        })
    }
    /// The file is as long as it was, and all that was cut is zeros.
    fn finds_zeros(&self, cpu: Cpu, memory: &Memory<SHIPS>, place: usize) {
        let has = self.uses(cpu, memory, place, Does::Reads);
        assert_eq!(has, Ok(ZEROS), "it isn't zeros behind the old end")
    }
    /// Half a page at the end.
    fn writes_at_the_end(&self, cpu: Cpu, file: &File<SHIPS>) {
        let end = || file.data.with(&mut top(), |data, _| data.len);
        let too_early = wrong!(TheEndIsFoundBeforeTheTurn).then(end);
        self.has_the_turn(cpu, file, || {
            let at = too_early.unwrap_or_else(end);
            let page = file.data.with(&mut top(), |data, _| {
                if wrong!(TheLengthComesFirst) {
                    data.len = at + 1
                }
                let new = || self.ram.new_page([Has::Zeros; 2]);
                data.pages[at / 2].get_or_insert_with(new).nr
            });
            self.ram.write(page, at % 2, Has::Written(cpu));
            file.data.with(&mut top(), |data, _| data.len = at + 1)
        })
    }
    /// Somebody writes from memory that isn't there. The file has its page already, and no bytes come.
    fn writes_nothing(&self, cpu: Cpu, file: &File<SHIPS>, n: usize) {
        self.has_the_turn(cpu, file, || {
            let is_new = file.data.with(&mut top(), |data, _| {
                let is_new = data.pages[n].is_none();
                data.pages[n].get_or_insert_with(|| self.ram.new_page([Has::Zeros; 2]));
                is_new
            });
            let gone = file.data.with(&mut top(), |data, _| {
                let is_mapped = data.mapped > 0 && !wrong!(AWriteOfNothingAsksNobody);
                let somebody_has_it = n * 2 < data.len && is_mapped;
                data.pages[n].take_if(|_| is_new && !somebody_has_it)
            });
            drop(gone)
        })
    }
    /// Half a page at the end, from its own program's memory. That may just be changing, and then it waits until that is over.
    fn writes_from(&self, cpu: Cpu, file: &File<SHIPS>, memory: &Memory<SHIPS>, place: usize) {
        self.has_the_turn(cpu, file, || {
            let me = self.me(cpu);
            let has = (memory.change).with_prompt(&mut top(), &me, |(), _| {
                self.uses(cpu, memory, place, Does::Reads)
            });
            assert_eq!(has, Ok([Has::First; 2]), "it writes what it has");
            let new = self.ram.new_page([Has::First, Has::Zeros]);
            file.data.with(&mut top(), |data, _| {
                data.pages[SECOND] = Some(new);
                data.len = ONE_PAGE + 1
            })
        })
    }
    /// `None` if it's behind the end. The copy comes after the hold, so the reader keeps the page meanwhile.
    fn reads(&self, file: &File<SHIPS>, at: Halves) -> Option<Has> {
        let (nr, page) = file.data.with(&mut top(), |data, _| {
            let is_there = at < data.len;
            let page = data.page(at / 2, &self.ram).filter(|_| is_there)?;
            Some((page.nr, page.clone()))
        })?;
        let _kept = Some(page).filter(|_| !wrong!(AReadKeepsNoPage));
        Some(self.ram.halves(nr)[at % 2])
    }
}
// ---- the scenarios ------------------------------------------------------------------------------

/// Where a mapping is.
const HERE: usize = 0;
const THERE: usize = 1;
/// The page that each cut takes away. The first one stays.
const SECOND: usize = 1;
/// Only the first page stays.
const ONE_PAGE: Halves = 2;
const OLD: [Has; 2] = [Has::Old; 2];
const ZEROS: [Has; 2] = [Has::Zeros; 2];

/// A program has the page already, or it comes just now. Once the cut is over it's behind the end.
fn a_touch<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
    let a = go!([it, memory] {
        for _ in 0..2 {
            let has = it.uses(Cpu::A, &memory, HERE, Does::Reads);
            assert!(matches!(has, Ok(OLD) | Err(Fault::BehindTheEnd)), "it found {has:?}")
        }
    });
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    join(a);
    let has = it.uses(Cpu::A, &memory, HERE, Does::Reads);
    assert_eq!(has, Err(Fault::BehindTheEnd))
}
/// A program touches the page in front of the new end, and that brings the one behind it too, if it comes before the cut.
fn a_neighbour<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    for (place, n) in [(HERE, 0), (THERE, SECOND)] {
        it.maps(Cpu::A, &memory, place, &file, (n, Kind::Shared))
    }
    let a = go!([it, memory] it.uses(Cpu::A, &memory, HERE, Does::Reads));
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    assert_eq!(join(a), Ok([Has::First; 2]));
    let has = it.uses(Cpu::A, &memory, THERE, Does::Reads);
    assert_eq!(has, Err(Fault::BehindTheEnd))
}
/// The program writes to a private mapping, so it makes a copy of the page just as that goes.
fn a_private_write<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Private));
    let a = go!([it, memory] {
        let has = it.uses(Cpu::A, &memory, HERE, Does::Stores);
        assert!(matches!(has, Ok([Has::Old, Has::Stored]) | Err(Fault::BehindTheEnd)), "it found {has:?}")
    });
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    join(a);
    it.makes_longer(Cpu::B, &file, WHOLE);
    it.finds_zeros(Cpu::A, &memory, HERE)
}
/// Two threads have read the page in a private mapping, and one of them writes. The other one finds that afterwards.
fn a_private_write_for_two<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A, Cpu::B]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Private));
    assert_eq!(it.uses(Cpu::B, &memory, HERE, Does::Reads), Ok(OLD));
    let a = go!([it, memory] it.uses(Cpu::A, &memory, HERE, Does::Stores));
    let has = it.uses(Cpu::B, &memory, HERE, Does::Reads);
    assert!(
        matches!(has, Ok([Has::Old, Has::Old | Has::Stored])),
        "it found {has:?}"
    );
    let new = Ok([Has::Old, Has::Stored]);
    assert_eq!(join(a), new);
    let has = it.uses(Cpu::B, &memory, HERE, Does::Reads);
    assert_eq!(has, new, "another thread still finds the file's page")
}
/// Somebody makes the file longer as soon as he has the turn, and a program has used the page before. If that was after the cut, it finds
/// zeros.
fn longer_beside_a_cut<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
    assert_eq!(it.uses(Cpu::A, &memory, HERE, Does::Reads), Ok(OLD));
    let a = go!([it, memory, file] {
        it.makes_longer(Cpu::A, &file, WHOLE);
        let has = it.uses(Cpu::A, &memory, HERE, Does::Reads);
        assert!(matches!(has, Ok(OLD | ZEROS) | Err(Fault::BehindTheEnd)), "it found {has:?}")
    });
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    join(a);
    it.makes_longer(Cpu::B, &file, WHOLE);
    it.finds_zeros(Cpu::A, &memory, HERE)
}
/// The parent has a copy of the page, and forks. The file gets longer again, and neither of the two finds the copy there.
fn a_fork_with_a_copy<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let parent = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &parent, HERE, &file, (SECOND, Kind::Private));
    let has = it.uses(Cpu::A, &parent, HERE, Does::Stores);
    assert_eq!(has, Ok([Has::Old, Has::Stored]));
    let a = go!([it, parent] it.forks(Cpu::A, &parent, &[Cpu::B]));
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    it.makes_longer(Cpu::B, &file, WHOLE);
    let child = join(a);
    it.finds_zeros(Cpu::A, &parent, HERE);
    it.finds_zeros(Cpu::B, &child, HERE)
}
/// The parent has an entry for a page of the file, and forks. The child has none, and asks the file.
fn a_fork_that_shares<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let parent = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &parent, HERE, &file, (SECOND, Kind::Shared));
    assert_eq!(it.uses(Cpu::A, &parent, HERE, Does::Reads), Ok(OLD));
    let a = go!([it, parent] it.forks(Cpu::A, &parent, &[Cpu::B]));
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    let child = join(a);
    let has = it.uses(Cpu::B, &child, HERE, Does::Reads);
    assert_eq!(has, Err(Fault::BehindTheEnd))
}
/// Nobody has the file mapped as the cut begins.
fn a_new_mapping<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    let a = go!([it, memory, file] {
        it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
        let has = it.uses(Cpu::A, &memory, HERE, Does::Reads);
        assert!(matches!(has, Ok(OLD) | Err(Fault::BehindTheEnd)), "it found {has:?}")
    });
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    join(a);
    let has = it.uses(Cpu::A, &memory, HERE, Does::Reads);
    assert_eq!(has, Err(Fault::BehindTheEnd))
}
/// The same, but the personality refuses a cut of a mapped file. One of the two was first, and the other one sees that.
fn a_refusal<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    let a = go!([it, memory, file] {
        it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
        it.uses(Cpu::A, &memory, HERE, Does::Reads)
    });
    let cut = it.cuts(Cpu::B, &file, ONE_PAGE, Look::RefusesAMappedOne);
    let has = join(a);
    match cut {
        Ok(()) => assert_eq!(has, Err(Fault::BehindTheEnd)),
        Err(Refused) => assert_eq!(has, Ok(OLD), "the cut was refused"),
    }
}
/// A copy moves to a place that the cut has passed already.
fn a_move<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &memory, THERE, &file, (SECOND, Kind::Private));
    let has = it.uses(Cpu::A, &memory, THERE, Does::Stores);
    assert_eq!(has, Ok([Has::Old, Has::Stored]));
    let a = go!([it, memory] it.moves(Cpu::A, &memory, THERE, HERE));
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    join(a);
    it.makes_longer(Cpu::B, &file, WHOLE);
    it.finds_zeros(Cpu::A, &memory, HERE);
    let has = it.uses(Cpu::A, &memory, THERE, Does::Reads);
    assert_eq!(
        has,
        Err(Fault::NothingIsMapped),
        "it's still at the old place"
    )
}
/// Nobody but a mapping keeps the file. It goes while another thread of the program uses the page.
fn the_last_mapping_goes<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A, Cpu::B]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
    drop(file);
    let a = go!([it, memory] {
        for _ in 0..2 {
            let has = it.uses(Cpu::A, &memory, HERE, Does::Reads);
            assert!(matches!(has, Ok(OLD) | Err(Fault::NothingIsMapped)), "it found {has:?}")
        }
    });
    it.unmaps(Cpu::B, &memory, HERE);
    join(a);
    let has = it.uses(Cpu::A, &memory, HERE, Does::Reads);
    assert_eq!(has, Err(Fault::NothingIsMapped))
}
/// It goes just as a cut asks whether there is one. If the cut hears that there is none, nobody has an entry any more.
fn the_last_mapping_beside_a_cut<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A, Cpu::B]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
    assert_eq!(it.uses(Cpu::B, &memory, HERE, Does::Reads), Ok(OLD));
    let a = go!([it, memory] it.unmaps(Cpu::A, &memory, HERE));
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    let has = it.uses(Cpu::B, &memory, HERE, Does::Reads);
    assert!(has.is_err(), "it found {has:?}");
    join(a)
}
/// Somebody kills a program with two threads. One has ended, and the other one still uses the page, until it hears of the kill too.
fn a_program_ends<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A, Cpu::B]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
    drop(file);
    let theirs = memory.clone();
    let a = go!([it] {
        for _ in 0..2 {
            let has = it.uses(Cpu::A, &theirs, HERE, Does::Reads);
            assert_eq!(has, Ok(OLD), "it still runs, and its files have gone")
        }
        it.ends(Cpu::A, theirs)
    });
    it.ends(Cpu::B, memory);
    join(a);
    let all_have_gone = it.ram.truth().pages.iter().all(|page| page.has_gone);
    assert!(
        all_have_gone,
        "nobody has the file any more, and a page of it is still there"
    )
}
/// The file ends in the middle of a page. The program may store behind the end there. Nobody finds that once the file is longer.
fn behind_the_end<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
    let a = go!([it, memory] {
        let has = it.uses(Cpu::A, &memory, HERE, Does::Stores);
        // A cut may come between the store and the look.
        assert!(matches!(has, Ok([Has::Old, Has::Stored | Has::Zeros])), "it found {has:?}")
    });
    let me = Cpu::B;
    assert_eq!(it.cuts(me, &file, WHOLE - 1, Look::LetsAll), Ok(()));
    join(a);
    it.makes_longer(me, &file, WHOLE);
    let has = it.reads(&file, WHOLE - 1);
    assert_eq!(
        has,
        Some(Has::Zeros),
        "what lay behind the end is in the file"
    )
}
/// A program writes to a file from a mapping of the same file, and another thread of it takes another mapping away. The writer has the turn and
/// waits for its memory's `change`. So nobody who has a `change` may wait for a turn.
fn a_write_from_a_mapping<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(ONE_PAGE);
    let memory = it.memory(&[Cpu::A, Cpu::B]);
    it.maps(Cpu::A, &memory, HERE, &file, (0, Kind::Shared));
    it.maps(Cpu::A, &memory, THERE, &file, (0, Kind::Shared));
    let a = go!([it, memory, file] it.writes_from(Cpu::A, &file, &memory, HERE));
    it.unmaps(Cpu::B, &memory, THERE);
    join(a);
    assert_eq!(it.reads(&file, ONE_PAGE), Some(Has::First))
}
/// The file ends in the middle of a page after the cut. A program that only reads finds zeros behind the end from then on, and nobody has to make the
/// file longer for that.
fn the_middle_of_a_page<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
    let a = go!([it, memory] {
        let has = it.uses(Cpu::A, &memory, HERE, Does::Reads);
        assert!(matches!(has, Ok([Has::Old, Has::Old | Has::Zeros])), "it found {has:?}")
    });
    assert_eq!(it.cuts(Cpu::B, &file, WHOLE - 1, Look::LetsAll), Ok(()));
    join(a);
    let has = it.uses(Cpu::A, &memory, HERE, Does::Reads);
    assert_eq!(
        has,
        Ok([Has::Old, Has::Zeros]),
        "what was cut is still behind the end"
    )
}
/// Somebody reads with a call just then. He has all of it, or hears that there's nothing.
fn a_read<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let a = go!([it, file] {
        let has = it.reads(&file, ONE_PAGE);
        assert!(matches!(has, Some(Has::Old | Has::Zeros) | None), "it read {has:?}")
    });
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    it.makes_longer(Cpu::B, &file, WHOLE);
    assert_eq!(it.reads(&file, ONE_PAGE), Some(Has::Zeros));
    join(a)
}
/// Both are in the file afterwards.
fn two_writes<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(ONE_PAGE);
    let a = go!([it, file] it.writes_at_the_end(Cpu::A, &file));
    it.writes_at_the_end(Cpu::B, &file);
    join(a);
    let has = [ONE_PAGE, ONE_PAGE + 1].map(|at| it.reads(&file, at));
    let [a, b] = [Cpu::A, Cpu::B].map(|cpu| Some(Has::Written(cpu)));
    assert!(
        has == [a, b] || has == [b, a],
        "one of the two is lost: {has:?}"
    )
}
/// Whoever sees that the file is longer finds what is new.
fn a_read_beside_a_write<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(ONE_PAGE);
    let a = go!([it, file] it.writes_at_the_end(Cpu::A, &file));
    let has = it.reads(&file, ONE_PAGE);
    let is_whole = matches!(has, None | Some(Has::Written(Cpu::A)));
    assert!(
        is_whole,
        "the file is longer, and what is new isn't there: {has:?}"
    );
    join(a)
}
/// The file has a hole. A program writes there through its mapping, just as somebody's `write` brings the page and finds no bytes for it. What the program
/// has written stays.
fn a_write_of_nothing<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file_with_a_hole();
    let memory = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
    stores_beside_a_write_of_nothing(&it, &file, &memory, || ())
}
/// The same, and the program maps the file only then.
fn a_write_of_nothing_first<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file_with_a_hole();
    let memory = it.memory(&[Cpu::A]);
    let maps = {
        let (it, file, memory) = (it.clone(), file.clone(), memory.clone());
        move || it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared))
    };
    stores_beside_a_write_of_nothing(&it, &file, &memory, maps)
}
fn stores_beside_a_write_of_nothing<const SHIPS: bool>(
    it: &Arc<Machine<SHIPS>>,
    file: &Arc<File<SHIPS>>,
    memory: &Arc<Memory<SHIPS>>,
    first: impl FnOnce() + Send + 'static,
) {
    let new = Ok([Has::Zeros, Has::Stored]);
    let a = go!([it, memory] {
        first();
        assert_eq!(it.uses(Cpu::A, &memory, HERE, Does::Stores), new);
        assert_eq!(it.uses(Cpu::A, &memory, HERE, Does::Reads), new)
    });
    it.writes_nothing(Cpu::B, file, SECOND);
    join(a);
    let has = it.reads(file, WHOLE - 1);
    assert_eq!(
        has,
        Some(Has::Stored),
        "what the program wrote isn't in the file"
    )
}
/// A program ends while a cut goes over the memories, and the cut is the last who keeps its memory. Two mappings are in it, and with the second one goes
/// their open file. The turn is over by then.
fn the_last_who_keeps_a_memory<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let file = it.file(WHOLE);
    let memory = it.memory(&[Cpu::A]);
    it.maps(Cpu::A, &memory, HERE, &file, (SECOND, Kind::Shared));
    it.maps_again(Cpu::A, &memory, HERE, THERE);
    assert_eq!(it.uses(Cpu::A, &memory, HERE, Does::Reads), Ok(OLD));
    let a = go!([it] it.ends(Cpu::A, memory));
    assert_eq!(it.cuts(Cpu::B, &file, ONE_PAGE, Look::LetsAll), Ok(()));
    join(a);
    assert!(
        !file.is_mapped(),
        "its memory has gone, and the file still counts a mapping"
    )
}
