//! Who lets go of a space (#6087). These scenarios come before the code: they say whether its plan can stand.
//!
//! The space, its tables and what a CPU remembers are sketches with only what these scenarios need. The locks are the kernel's own. These
//! are the plan's rules:
//!
//! 1. A space has contents, which are its mappings and its lists of pages, and it has tables. **The contents belong to the programs that have the
//!    space, and the tables to whoever has a count on it.** A CPU has such a count until it goes to another space.
//! 2. Programs are counted under one lock, and only one of them ever hears that nobody has the space any more. That one takes the contents out, in one
//!    hold of the layout. From then on they're its own.
//! 3. It ends them before it tells anybody that it has ended, or become another program: neither its parent, nor a maker who waits for it, nor whoever
//!    stands in line for its memory.
//! 4. **Nobody flushes for that.** No program runs in the space, so no instruction uses one of its addresses. A CPU that still has it may walk its tables
//!    and read ahead through an old entry, whatever the page is by then. Nobody sees what it finds. It may also note in a table that it was there,
//!    and so the tables stay.
//! 5. So a CPU forgets all that it remembers of a space before a program runs on it in another one.
//! 6. Others may have a count and come to the layout: a cut of a file, and a look for unused pages. Both look again in each hold, and in an emptied space
//!    they find nothing.
//!
//! **What must never happen:** somebody has heard of an end, and a page of it still counts. A CPU walks a table that has gone. A program
//! finds a page that isn't its own.
//!
//! A page that a look for unused ones has taken just before is on that CPU's way back. Whoever stands in line for memory counts on it already.
//!
//! **What this leaves out.** A space has one place, with a mapping and one page. What ends in parts here ends at once. Memory never runs out, and nobody
//! is killed while he waits. Loom tries every order, and in the last two scenarios those with five forced switches at most.
use super::platform::{Loom, Seat, World, cpu, go, join, top, whole};
use carrick_sync::{
    At, ChangeL, Current, HeapL, Law, LayoutL, Level, Locked, Mutex, RwMutex, SizeL, Until, Word,
};
use carrick_wire::wrong;
use loom::sync::{Mutex as ByStep, MutexGuard};
use std::{mem::replace, sync::Arc, vec::Vec};

scenarios! {
    a_program_ends_and_a_cpu_still_has_its_space = || a_cpu_still_has_it::<SHIPS>(Goes::Ends), None, None;
    an_execve_and_a_cpu_still_has_the_old_space = || a_cpu_still_has_it::<SHIPS>(Goes::BecomesAnother), None, None;
    the_last_two_programs_go_at_once = two_go::<SHIPS>, None, None;
    one_of_two_programs_goes = another_one_stays::<SHIPS>, None, None;
    a_cut_beside_an_end = a_cut::<SHIPS>, Some(5), Some(5);
    a_look_for_unused_pages_beside_an_end = a_look::<SHIPS>, Some(5), Some(5);
}

// ---- what is true -------------------------------------------------------------------------------

/// Bare: which page of all that there ever were. None comes twice.
type FrameNr = usize;
/// What is true, whoever knows it. Its lock is loom's, so loom tries each look before and after whatever others do.
#[derive(Default)]
struct Truth {
    pages: Vec<Stands>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stands {
    IsThere,
    /// A look for unused pages has it. Whoever stands in line for memory knows of it and waits.
    OnItsWay,
    HasGone,
}
#[derive(Clone, Default)]
struct Ram(Arc<ByStep<Truth>>);
impl Ram {
    fn truth(&self) -> MutexGuard<'_, Truth> {
        self.0.lock().unwrap()
    }
    fn page(&self) -> Page {
        let mut truth = self.truth();
        truth.pages.push(Stands::IsThere);
        let nr = truth.pages.len() - 1;
        let ram = self.clone();
        Page { nr, ram }
    }
    fn has_gone(&self, nr: FrameNr) -> bool {
        self.truth().pages[nr] == Stands::HasGone
    }
}
struct Page {
    nr: FrameNr,
    ram: Ram,
}
impl Drop for Page {
    fn drop(&mut self) {
        let before = replace(&mut self.ram.truth().pages[self.nr], Stands::HasGone);
        // If a scenario has failed already, it says that.
        if !std::thread::panicking() {
            assert_ne!(before, Stands::HasGone, "a page goes twice")
        }
    }
}
// ---- spaces -------------------------------------------------------------------------------------

/// A file is mapped at the one place.
struct Mapping;
/// Goes with the program.
struct Contents {
    mapping: Option<Mapping>,
    /// Nobody else has it.
    page: Option<Page>,
}
/// Goes with the last count on the space.
struct Tables {
    /// The page that the one entry names. A CPU reads it without any lock.
    entry: ByStep<Option<FrameNr>>,
    /// Loom's, as is the entry's.
    have_gone: ByStep<bool>,
}
struct Owners {
    /// Bare: so many programs.
    have_it: u32,
    /// Whoever stands in line for memory still waits for this one.
    is_awaited: bool,
}
impl Law for Owners {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Still {
    AProgram,
    Nobody,
}
struct Space<const SHIPS: bool> {
    owners: Locked<Owners, HeapL, Loom<SHIPS>>,
    change: Mutex<(), ChangeL, Loom<SHIPS>>,
    layout: RwMutex<Contents, LayoutL, Loom<SHIPS>>,
    tables: Tables,
}

/// Each thread here is a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cpu {
    A,
    B,
}
const CPUS: usize = 2;
/// How a program lets go of its space.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Goes {
    /// Its parent hears.
    Ends,
    /// Whoever made it and waits for it goes on.
    BecomesAnother,
}
struct Machine<const SHIPS: bool> {
    ram: Ram,
    /// What each CPU remembers of an entry.
    know: [ByStep<Option<FrameNr>>; CPUS],
    words: [Word<Loom<SHIPS>>; CPUS],
    _clocks: Arc<World<SHIPS>>,
}
impl<const SHIPS: bool> Machine<SHIPS> {
    fn new() -> Arc<Self> {
        Arc::new(Machine {
            ram: Ram::default(),
            know: [(); CPUS].map(|_| ByStep::new(None)),
            words: [(); CPUS].map(|_| Word::new(Seat::new())),
            _clocks: World::new(),
        })
    }
    fn me(&self, cpu: Cpu) -> Current<'_, Loom<SHIPS>> {
        // SAFETY: each thread here has its own.
        unsafe { Current::new(&self.words[cpu as usize]) }
    }
    /// So many programs have it. They have touched its page.
    fn space(&self, have_it: u32) -> (Arc<Space<SHIPS>>, FrameNr) {
        let page = self.ram.page();
        let had = page.nr;
        let space = Space {
            owners: Locked::new(Owners {
                have_it,
                is_awaited: true,
            }),
            change: Mutex::new(()),
            tables: Tables {
                entry: ByStep::new(Some(page.nr)),
                have_gone: ByStep::new(false),
            },
            layout: RwMutex::new(Contents {
                mapping: Some(Mapping),
                page: Some(page),
            }),
        };
        (Arc::new(space), had)
    }

    // ---- what a CPU does ------------------------------------------------------------------------

    /// It has the space, whoever runs there, and may walk its tables at any time. What it finds it may remember. It also notes there that it was, so they
    /// have to be there.
    fn walks(&self, cpu: Cpu, space: &Space<SHIPS>) {
        let mut knows = self.know[cpu as usize].lock().unwrap();
        let entry = space.tables.entry.lock().unwrap();
        let have_gone = *space.tables.have_gone.lock().unwrap();
        assert!(!have_gone, "a CPU walks a table that has gone");
        *knows = *entry
    }
    /// It goes to another space, or to none.
    fn leaves(&self, cpu: Cpu, space: Arc<Space<SHIPS>>) {
        if !wrong!(ACpuRemembersASpaceThatItHasLeft) {
            *self.know[cpu as usize].lock().unwrap() = None
        }
        self.drops(space)
    }
    /// One count less. Whoever is last ends the tables.
    fn drops(&self, space: Arc<Space<SHIPS>>) {
        // So loom sees that it counts who is last.
        drop(self.ram.truth());
        drop(space)
    }
    /// A program uses the page that it has at the one place. It runs in the space, and has the page.
    fn uses(&self, cpu: Cpu, space: &Space<SHIPS>, its: FrameNr) {
        if self.know[cpu as usize].lock().unwrap().is_none() {
            self.walks(cpu, space)
        }
        let found = *self.know[cpu as usize].lock().unwrap();
        assert_eq!(
            found,
            Some(its),
            "a program finds a page that isn't its own"
        );
        assert!(!self.ram.has_gone(its), "a program's page has gone")
    }

    // ---- what a program does --------------------------------------------------------------------

    /// One program less. Says who has the space now.
    fn lets_go(&self, space: &Space<SHIPS>) -> Still {
        let of = |left: u32| match left {
            0 => Still::Nobody,
            _ => Still::AProgram,
        };
        let goes = |owners: &mut Owners| {
            owners.have_it -= 1;
            of(owners.have_it)
        };
        if wrong!(ItLooksAndThenLetsGo) {
            let still = (space.owners).with(&mut top(), |owners, _| of(owners.have_it - 1));
            (space.owners).with(&mut top(), |owners, _| goes(owners));
            return still;
        }
        (space.owners).with(&mut top(), |owners, _| goes(owners))
    }
    /// A program that ran on this CPU doesn't need its space any more. The CPU has left it already.
    fn goes(&self, cpu: Cpu, space: Arc<Space<SHIPS>>, had: FrameNr, goes: Goes) {
        *self.know[cpu as usize].lock().unwrap() = None;
        let still = self.lets_go(&space);
        let is_mine = still == Still::Nobody || wrong!(TheFirstWhoGoesTakesAll);
        let stays = wrong!(TheContentsStayWithTheSpace);
        let contents = (is_mine && !stays).then(|| self.takes_out(cpu, &space));
        let too_early = match goes {
            Goes::Ends => wrong!(AParentHearsBeforeTheContentsGo),
            Goes::BecomesAnother => wrong!(AMakerGoesOnBeforeTheContentsGo),
        };
        if too_early {
            self.hears(goes, still, had)
        }
        drop(contents);
        if still == Still::Nobody && !wrong!(ItCountsUntilItsTablesGo) {
            (space.owners).with(&mut top(), |owners, _| owners.is_awaited = false)
        }
        if still == Still::Nobody {
            let is_awaited = (space.owners).with(&mut top(), |owners, _| owners.is_awaited);
            assert!(
                !is_awaited,
                "somebody waits for a memory that has nothing any more"
            )
        }
        self.hears(goes, still, had);
        self.drops(space)
    }
    fn takes_out(&self, cpu: Cpu, space: &Space<SHIPS>) -> Contents {
        let me = self.me(cpu);
        let its = (space.layout).write(&mut top(), &me, |its, _| Contents {
            mapping: its.mapping.take(),
            page: its.page.take(),
        });
        if wrong!(TheTablesGoWithTheContents) {
            *space.tables.have_gone.lock().unwrap() = true
        }
        its
    }
    /// From here on somebody else may look, on any CPU. So what they'd find is asked for right here.
    fn hears(&self, goes: Goes, still: Still, had: FrameNr) {
        if still == Still::AProgram {
            return;
        }
        let truth = self.ram.truth();
        let it_has_gone = truth.pages[had] != Stands::IsThere;
        drop(truth);
        match goes {
            Goes::Ends => assert!(
                it_has_gone,
                "its parent has heard of the end, and a page of it still counts"
            ),
            Goes::BecomesAnother => assert!(
                it_has_gone,
                "its maker goes on, and a page of the old memory still counts"
            ),
        }
    }
}

// ---- the scenarios ------------------------------------------------------------------------------

/// A thread of the program has run on the other CPU, which has gone on with nothing since. Then somebody else's program runs there.
fn a_cpu_still_has_it<const SHIPS: bool>(goes: Goes) {
    let it = Machine::<SHIPS>::new();
    let (space, had) = it.space(1);
    let (another, its) = it.space(1);
    let b = {
        let (it, space) = (it.clone(), space.clone());
        go!([] {
            it.walks(Cpu::B, &space);
            it.leaves(Cpu::B, space);
            it.uses(Cpu::B, &another, its)
        })
    };
    it.goes(Cpu::A, space, had, goes);
    join(b)
}
/// Exactly one of the two takes the contents, whoever that is.
fn two_go<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let (space, had) = it.space(2);
    let b = {
        let (it, space) = (it.clone(), space.clone());
        go!([] it.goes(Cpu::B, space, had, Goes::BecomesAnother))
    };
    it.goes(Cpu::A, space.clone(), had, Goes::Ends);
    join(b);
    // The space is still there.
    assert!(
        it.ram.has_gone(had),
        "both have gone, and nobody took what they had"
    );
    drop(space)
}
/// The other one runs on, and uses what both had.
fn another_one_stays<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let (space, had) = it.space(2);
    let b = {
        let (it, space) = (it.clone(), space.clone());
        go!([] {
            for _ in 0..2 {
                it.uses(Cpu::B, &space, had)
            }
        })
    };
    it.goes(Cpu::A, space.clone(), had, Goes::Ends);
    join(b);
    it.uses(Cpu::B, &space, had)
}
/// The file gets shorter as the last program that maps it ends. The cut has a count on the space, and holds its file's turn all the while. The parent needn't
/// wait for it.
fn a_cut<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let (space, had) = it.space(1);
    let turn = Arc::new(Mutex::<(), SizeL, Loom<SHIPS>>::new(()));
    let b = {
        let (it, space) = (it.clone(), space.clone());
        go!([] {
            let me = it.me(Cpu::B);
            let done = turn.with(&mut top(), &me, Until::default(), |(), at| {
                space.change.with_prompt(at, &me, |(), at| {
                    let before = (space.layout).write(at, &me, |its, _| its.mapping.is_some());
                    (space.layout).write(at, &me, |its, _| {
                        let is_there = if wrong!(ACutLooksOnlyOnce) {
                            before
                        } else {
                            its.mapping.is_some()
                        };
                        if is_there {
                            let _its = (its.mapping.as_ref()).expect("a cut finds no mapping");
                            *space.tables.entry.lock().unwrap() = None
                        }
                    })
                });
                // It may be the last who has the space, and ends the tables alone.
                it.drops(space)
            });
            done.unwrap_or_else(|_| unreachable!("nobody is killed here"))
        })
    };
    it.goes(Cpu::A, space, had, Goes::Ends);
    join(b)
}
/// Somebody is short of memory, and looks for a page that nobody has used. In the first hold he finds where one may be, and in the next one he takes it.
fn a_look<const SHIPS: bool>() {
    let it = Machine::<SHIPS>::new();
    let (space, had) = it.space(1);
    let (its, seen) = (it.clone(), space.clone());
    let b = go!([] {
        let me = its.me(Cpu::B);
        let may_be = (seen.layout).write(&mut top(), &me, |its, _| its.page.is_some());
        if !may_be {
            return its.drops(seen);
        }
        let page = (seen.layout).write(&mut top(), &me, |it, _| {
            let page = it.page.take();
            if let Some(page) = &page {
                its.ram.truth().pages[page.nr] = Stands::OnItsWay
            }
            if wrong!(ALookTrustsWhatItSaw) {
                return Some(page.expect("a look finds no page"));
            }
            page
        });
        drop(page);
        its.drops(seen)
    });
    it.goes(Cpu::A, space, had, Goes::Ends);
    join(b)
}
