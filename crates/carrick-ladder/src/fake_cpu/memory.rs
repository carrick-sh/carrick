//! What a page table means to a fake CPU.
//!
//! The tables are real ones in the machine's RAM: four levels of 512 entries. But a CPU doesn't find what they
//! say now. **It finds the oldest that the contract allows,** because a real CPU may look at any entry of a
//! space at any time, long before a program uses the page, and keep what it saw:
//!
//! - *An entry that has changed* stays the old one until somebody has waited for a flush. After that a CPU has
//!   what was there when the flush began, because it may have looked again at once.
//! - *An entry that is new* counts once somebody has published it. Until then a CPU may have seen it or not. So
//!   of those that it meets, the first isn't there, the second is, and so on.
//! - *A table that is gone* is still there for a CPU, until somebody has waited for a flush of any page that it was for.
//!   Until then its frame is nobody else's.
//! - *A CPU that has found nothing* may have looked long before it says so. So it goes on finding nothing until it has
//!   a barrier of its own, though another CPU has published the entry meanwhile: an Arm CPU without FEAT_ETS2 may
//!   do that. Entering a program is a barrier, and so are a flush and `publish_entries`. A refusal is one too, because it's an
//!   exception: whoever finds nothing though an entry is published finds it the next time.
//! - *A page that got its right to write back* ([`Arch::may_write_now`]) needs no flush: a CPU that has refused something there finds
//!   the new entry the next time, as an x86-64 CPU does after a page fault. **Only this CPU does.** All others still find the old one,
//!   until they refuse something too or somebody has waited for a flush. After any other change it refuses until a flush, though an x86-64
//!   CPU wouldn't: on arm64 it may, and one test has to do for both.
//!
//! So a flush that is missing, that begins too early, or that nobody waits for, always shows. What a real CPU
//! may do as well, and this one never does: forget an entry by itself.
//!
//! For all that there's a copy of the tables beside RAM, which has what a CPU finds. And a program runs what was
//! in its frame when somebody last published that as code.
use super::{Host, here, machine, place};
use crate::one_each::{OneEach, Place};
use carrick_arch::*;
use carrick_machine::GuestRam;
use carrick_wire::{Racy, check, index, wrong};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    ops::Range,
    ptr::NonNull,
    sync::{
        MutexGuard,
        atomic::{
            AtomicBool, AtomicU32, AtomicU64,
            Ordering::{Acquire, Relaxed, Release, SeqCst},
        },
    },
};

/// Bit 0: something is there. Bit 1: it's a table. Bit 2: a program may write. Bit 3: it may run. The
/// frame's number is above bit 12.
pub struct FakePte;
const THERE: u64 = 1;
const TABLE: u64 = 2;
const WRITE: u64 = 4;
const RUN: u64 = 8;
const FRAME: u32 = 12;
/// In a first table, for whatever isn't the program's.
const KERNELS: u64 = 1 << 63;
impl PteFormat for FakePte {
    fn encode(entry: Entry) -> u64 {
        let (frame, bits) = match entry {
            Entry::Absent => return 0,
            Entry::Table(frame) => (frame, TABLE),
            Entry::Page(frame, rights) => {
                let write = if rights.write { WRITE } else { 0 };
                (frame, write | if rights.execute { RUN } else { 0 })
            }
        };
        frame.0 << FRAME | bits | THERE
    }
    fn decode(raw: u64) -> Entry {
        let (frame, bits) = (Frame(raw >> FRAME), raw & (PAGE as u64 - 1));
        match bits {
            0 if raw == 0 => Entry::Absent,
            _ if bits == THERE | TABLE => Entry::Table(frame),
            _ if bits & !(WRITE | RUN) == THERE => Entry::Page(
                frame,
                Rights {
                    write: bits & WRITE != 0,
                    execute: bits & RUN != 0,
                },
            ),
            _ if raw == KERNELS => panic!("this entry is the kernel's, and no program's"),
            _ => panic!("nobody wrote {raw:#x} as a page-table entry"),
        }
    }
}

const ENTRIES: usize = PAGE / 8;
/// So many entries of a first table are the program's.
const PROGRAMS: usize = index(UserVa::END / PAGE as u64 / (ENTRIES as u64).pow(3)) + 1;

/// No other space ever has the same number. So what a CPU remembers of one that is gone never fits a new one.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SpaceId(u64);
/// A program's page, by number.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Page(u64);
impl Page {
    fn of(at: u64) -> Page {
        Page(at / PAGE as u64)
    }
    /// Where its entry is in a table of this level.
    fn place(self, level: u32) -> usize {
        index(self.0 / (ENTRIES as u64).pow(level)) % ENTRIES
    }
}

pub struct FakeRoot {
    table: Frame,
    space: SpaceId,
    /// Some CPU has had it, and [`Spaces`] knows.
    used: AtomicBool,
}
impl Drop for FakeRoot {
    fn drop(&mut self) {
        let mut spaces = spaces();
        // Its tables have to be there still, because a CPU could look until now.
        let gone = each_page(self.table, |_, _, _| {});
        let is_over = gone.is_empty() || !self.used.load(Relaxed);
        assert!(
            is_over,
            "a space goes, and nobody has flushed since a table went"
        );
        spaces.there.remove(&self.space);
        drop(spaces);
        for cpu in &machine().cpus {
            let mut user = lock(cpu);
            let gone = user.active.is_none_or(|(_, space)| space != self.space);
            assert!(gone, "a space goes while CPU {} uses it", cpu.head.id.0);
            user.known.retain(|(space, _), _| *space != self.space);
            user.nothing.retain(|(space, _)| *space != self.space);
            user.looked.retain(|(space, _)| *space != self.space);
            user.again.retain(|(space, _)| *space != self.space);
        }
        if let Some(then) = AT_A_ROOTS_END.take() {
            then()
        }
    }
}
thread_local! {
    static AT_A_ROOTS_END: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}
/// Does `then` as soon as a space gives up its root on this thread. All its tables are still there, and have just been looked at
/// for the last time here. From now on only the kernel looks at them, to give them back.
pub fn at_a_roots_end(then: impl FnOnce() + 'static) {
    AT_A_ROOTS_END.set(Some(Box::new(then)))
}

/// All spaces that there are. Whoever changes what CPUs find in their tables has this lock. Whoever only looks
/// doesn't, so that two CPUs that look don't hear of each other.
#[derive(Default)]
pub(super) struct Spaces {
    there: HashMap<SpaceId, Space>,
    /// How many flushes have begun.
    flushes: u64,
}
struct Space {
    first: Frame,
    /// Before any CPU has had it, nobody can have seen an entry, and nobody needs a flush.
    used: bool,
    /// For each page, the number of the last flush that may not change any more what CPUs find there. That's the
    /// last one that was for the page, or that had begun when somebody published it.
    flushed: HashMap<Page, u64>,
    /// Pages that got their right to write back.
    raised: HashMap<Page, Raised>,
}
struct Raised {
    /// So many flushes had begun by then. A later one for that page ends this.
    begun: u64,
    /// What the entry said. If it says something else by now, that isn't the change that nobody needs a flush for.
    entry: u64,
}
/// As [`Arch::may_write_now`].
pub(super) fn may_write_now(root: &FakeRoot, page: UserVa) {
    let mut spaces = spaces();
    let begun = spaces.flushes;
    let space = spaces.there.get_mut(&root.space);
    let raised = &mut space.expect("it has a root").raised;
    let page = Page::of(page.get());
    let entry = entry(root.table, page, in_ram).expect("it has an entry");
    let entry = entry.load(Acquire);
    raised.insert(page, Raised { begun, entry });
}
/// Whether that page's right came back since the last flush for it, and nothing else has happened to it.
fn is_raised((space, page): (SpaceId, Page)) -> bool {
    let spaces = spaces();
    let space = spaces.there.get(&space);
    let is_raised = space.is_some_and(|space| {
        let now = entry(space.first, page, in_ram).map(|entry| entry.load(Acquire));
        let raised = space.raised.get(&page);
        raised.is_some_and(|raised| now == Some(raised.entry) || wrong!(ARaisedPageIsForgiven))
    });
    is_raised || wrong!(AnyRefusalLooksAgain)
}
fn spaces() -> MutexGuard<'static, Spaces> {
    machine().spaces.lock().expect("a panic ends the process")
}
impl Spaces {
    /// It can't tell which CPU wrote an entry, so it publishes them all.
    fn publish(&mut self) {
        for space in self.there.values_mut() {
            let gone = each_page(space.first, |page, now, found| {
                if found.load(Relaxed) == 0 || !space.used {
                    found.store(now, Release);
                    // A flush that is still to end has only seen what was there before.
                    if !wrong!(AFlushTakesAwayANewPage) {
                        space.flushed.insert(page, self.flushes);
                    }
                }
            });
            if !space.used {
                gone.iter().rev().for_each(Gone::forget)
            }
        }
    }
}

/// Where a table is.
fn in_ram(table: Frame) -> &'static [AtomicU64; ENTRIES] {
    // SAFETY: a whole frame, there for ever, and all uses of an entry are atomic.
    unsafe { place(table).cast().as_ref() }
}
/// Where its copy is.
fn as_found(table: Frame) -> &'static [AtomicU64; ENTRIES] {
    // SAFETY: as above.
    unsafe { beside(machine().found(), table).cast().as_ref() }
}
/// `frame`'s place in what is as long as RAM.
fn beside(area: &GuestRam, frame: Frame) -> NonNull<u8> {
    let at = place(frame).addr().get() - machine().ram().mapping().0.addr().get();
    // SAFETY: as long as RAM, where the frame is.
    unsafe { area.mapping().0.add(at) }
}
/// A table that no entry names any more, but a CPU may still go through it.
struct Gone {
    table: Frame,
    /// Those that were found through it.
    pages: Range<u64>,
    /// Where CPUs still find its name.
    name: &'static AtomicU64,
}
impl Gone {
    fn is_nobody_elses(&self) {
        let mut entries = in_ram(self.table).iter();
        let empty = entries.all(|entry| entry.load(Acquire) == 0);
        assert!(
            empty,
            "a CPU may still go through a table that is somebody else's"
        );
    }
    /// Every CPU has flushed. What is in this one has to be gone before.
    fn forget(&self) {
        let mut found = as_found(self.table).iter();
        let empty = found.all(|entry| entry.load(Relaxed) == 0);
        assert!(
            empty,
            "a table went, and a CPU may still have one of its pages"
        );
        self.name.store(0, Release)
    }
}
/// Gives `each` what the entry of every page says now, and what CPUs find instead, but for those where both say
/// nothing. CPUs find every table that there is from now on. Returns those that are gone, each before the ones that it named.
/// The caller has [`spaces`].
fn each_page(first: Frame, mut each: impl FnMut(Page, u64, &AtomicU64)) -> Vec<Gone> {
    let mut all_gone = Vec::new();
    let mut todo = vec![(3, 0, first)];
    while let Some((level, start, table)) = todo.pop() {
        let programs = if level == 3 { PROGRAMS } else { ENTRIES };
        let both = in_ram(table).iter().zip(as_found(table)).take(programs);
        for (n, (now, found)) in (start..).zip(both) {
            let (now, old) = (now.load(Acquire), found.load(Relaxed));
            if (now, old) == (0, 0) {
                continue;
            }
            if level == 0 {
                each(Page(n), now, found);
                continue;
            }
            let Entry::Table(next) = FakePte::decode(if now == 0 { old } else { now }) else {
                panic!("a page is where a table should be")
            };
            if now == 0 {
                let each_has = (ENTRIES as u64).pow(level);
                let gone = Gone {
                    table: next,
                    pages: n * each_has..(n + 1) * each_has,
                    name: found,
                };
                gone.is_nobody_elses();
                all_gone.push(gone)
            } else if old != 0 {
                assert_eq!(
                    now, old,
                    "a table takes the place of another, and nobody has flushed"
                )
            } else {
                // It may be left from another space's table.
                as_found(next)
                    .iter()
                    .for_each(|entry| entry.store(0, Relaxed));
                found.store(now, Release)
            }
            todo.push((level - 1, n * ENTRIES as u64, next))
        }
    }
    all_gone
}
/// The entry for `page` in tables that lie at `at`. `None` if a table is missing on the way.
fn entry(
    first: Frame,
    page: Page,
    at: fn(Frame) -> &'static [AtomicU64; ENTRIES],
) -> Option<&'static AtomicU64> {
    let mut table = first;
    for level in [3, 2, 1] {
        table = match FakePte::decode(at(table)[page.place(level)].load(Acquire)) {
            Entry::Table(next) => next,
            Entry::Absent => return None,
            Entry::Page(..) => panic!("a page is where a table should be"),
        }
    }
    Some(&at(table)[page.place(0)])
}
fn look_up(
    first: Frame,
    page: Page,
    at: fn(Frame) -> &'static [AtomicU64; ENTRIES],
) -> Option<(Frame, Rights)> {
    match FakePte::decode(entry(first, page, at)?.load(Acquire)) {
        Entry::Page(frame, rights) => Some((frame, rights)),
        Entry::Absent => None,
        Entry::Table(_) => panic!("a table is where a page should be"),
    }
}

/// What a CPU knows about programs' memory.
#[derive(Default)]
pub(super) struct User {
    active: Option<(Frame, SpaceId)>,
    /// What it has used. Until a flush it finds nothing else there anyway, unless nobody has published it.
    known: HashMap<(SpaceId, Page), (Frame, Rights)>,
    /// Where it has found nothing. It goes on like that until somebody publishes what is there.
    nothing: HashSet<(SpaceId, Page)>,
    /// It has refused something because of the entry there. If its right has come back by the next time, it looks at the tables
    /// themselves.
    again: HashSet<(SpaceId, Page)>,
    /// The same as `nothing`, since its last barrier.
    looked: HashSet<(SpaceId, Page)>,
    /// The last entry that it met before anybody had published it wasn't there. The next one is.
    refused: bool,
}
fn lock(cpu: &super::One) -> MutexGuard<'_, User> {
    cpu.user.lock().expect("a panic ends the process")
}
impl User {
    /// Where the page at `at` is, if the program may do that.
    fn find(&mut self, at: u64, access: Access) -> Result<Frame, Refused> {
        let (first, space) = self.active.ok_or(Refused)?;
        UserVa::new(at).ok_or(Refused)?;
        let which = (space, Page::of(at));
        let looks_again = self.again.remove(&which) && is_raised(which);
        if looks_again {
            self.known.remove(&which);
            self.again.insert(which);
        }
        let known = self.known.get(&which).copied();
        let known = known.filter(|_| !wrong!(NothingIsRemembered));
        let found = known.or_else(|| self.look(first, which));
        let (frame, rights) = found.ok_or(Refused)?;
        let may = match access {
            Access::Read => true,
            Access::Write => rights.write || wrong!(EveryPageMayBeWritten),
            Access::Execute => rights.execute || wrong!(EveryPageMayRun),
        };
        if may {
            return Ok(frame);
        }
        if !wrong!(ARefusedEntryStays) {
            self.again.insert(which);
        }
        Err(Refused)
    }
    /// At a page that it doesn't know.
    fn look(&mut self, first: Frame, which: (SpaceId, Page)) -> Option<(Frame, Rights)> {
        let now = || look_up(first, which.1, in_ram);
        let found = match look_up(first, which.1, as_found) {
            _ if wrong!(NothingIsRemembered) => now(),
            _ if wrong!(NobodyLooksAhead) => now(),
            _ if self.again.remove(&which) => {
                if wrong!(ARefusalIsForAll) {
                    let [new, old] = [in_ram, as_found].map(|side| entry(first, which.1, side));
                    let new = new.expect("it has just refused").load(Acquire);
                    old.expect("and it was found").store(new, Release)
                }
                now()
            }
            Some(_) if self.looked.remove(&which) && !wrong!(NobodyNeedsABarrier) => {
                if wrong!(ARefusalIsNoBarrier) {
                    self.looked.insert(which);
                }
                return None;
            }
            Some(found) => Some(found),
            None => self.too_early(which, now()),
        };
        match found {
            Some(found) => drop(self.known.insert(which, found)),
            None => {
                self.nothing.insert(which);
                self.looked.insert(which);
            }
        }
        found
    }
    /// There may be something that nobody has published. Whether this CPU sees that is up to the CPU.
    fn too_early<T>(&mut self, which: (SpaceId, Page), new: Option<T>) -> Option<T> {
        if wrong!(AnEmptyEntryIsReadAgain) {
            return new;
        }
        if self.nothing.contains(&which) || wrong!(NothingIsThereTooEarly) {
            return None;
        }
        let new = new?;
        self.refused = !self.refused;
        (!self.refused).then_some(new)
    }
}

/// Gives `f` the `len` bytes that the program has at `at`, all in one page. A flush waits until it's done.
pub(super) fn reach<R>(
    at: u64,
    len: usize,
    access: Access,
    f: impl FnOnce(Racy<'_>) -> R,
) -> Result<R, Refused> {
    let within = index(at % PAGE as u64);
    check(within + len <= PAGE, "more than one page");
    let machine = machine();
    machine.stop_if_held(at, len);
    let mut user = lock(machine.cpu(here()));
    let frame = user.find(at, access)?;
    let is_theirs = access == Access::Write && machine.is_an_images(frame);
    assert!(!is_theirs, "a program may write to an image's page");
    let start = if access == Access::Execute && !wrong!(NewCodeRunsAtOnce) {
        machine.code_of(frame)
    } else {
        place(frame)
    };
    let _until_the_end = (!wrong!(ThePageIsLetGoTooEarly)).then_some(user);
    if machine.dawdles.load(Relaxed) {
        (0..4).for_each(|_| std::thread::yield_now())
    }
    // SAFETY: inside the frame, which stays mapped. That a program's page is never plain bytes to anybody is the
    // kernel's to keep. If it gives a page away too early, this is a data race in the test's own process.
    Ok(f(unsafe { Racy::new(start.add(within), len) }))
}

/// # Safety
/// As [`Arch::new_root`].
pub(super) unsafe fn new_root(table: Frame) -> FakeRoot {
    static SPACES: AtomicU64 = AtomicU64::new(0);
    let space = SpaceId(SPACES.fetch_add(1, Relaxed));
    let (kernels, found) = (in_ram(table).iter().skip(PROGRAMS), as_found(table));
    if !wrong!(TheKernelsPartIsEmpty) {
        kernels.for_each(|entry| entry.store(KERNELS, Relaxed));
    }
    found.iter().for_each(|entry| entry.store(0, Relaxed));
    let new = Space {
        first: table,
        used: false,
        flushed: HashMap::new(),
        raised: HashMap::new(),
    };
    spaces().there.insert(space, new);
    FakeRoot {
        table,
        space,
        used: AtomicBool::new(false),
    }
}
/// # Safety
/// As [`Arch::activate`].
pub(super) unsafe fn activate(root: &FakeRoot) {
    machine().stop_if_held(Host::ACTIVATES + u64::from(here().0), 1);
    // Only the first time, so that it doesn't tell a CPU what others have done.
    if !root.used.load(Relaxed) {
        let mut spaces = spaces();
        let space = spaces.there.get_mut(&root.space);
        space.expect("it has a root").used = true;
        root.used.store(true, Relaxed)
    }
    barrier();
    lock(machine().cpu(here())).active = Some((root.table, root.space))
}
pub(super) fn activate_kernel() {
    lock(machine().cpu(here())).active = None
}

pub enum FakeFlush {
    Pages(SpaceFlush),
    /// The kernel's stacks in these places.
    Stacks(Vec<usize>),
}
impl Flush for FakeFlush {
    fn wait(self) {
        match self {
            FakeFlush::Pages(flush) => flush.wait(),
            FakeFlush::Stacks(places) => super::stacks_are_gone(places),
        }
    }
}
/// Every CPU has been told to flush, and has looked at the entries again at once.
pub struct SpaceFlush {
    space: SpaceId,
    pages: Range<u64>,
    number: u64,
    /// What was there.
    seen: Vec<(Page, u64)>,
    gone: Vec<Gone>,
}
pub(super) fn flush(root: &FakeRoot, range: VaRange) -> FakeFlush {
    FakeFlush::Pages(starts_flush((root.table, root.space), range))
}
fn starts_flush((table, space): (Frame, SpaceId), range: VaRange) -> SpaceFlush {
    let mut spaces = spaces();
    spaces.publish();
    spaces.flushes += 1;
    let start = Page::of(range.start.get()).0;
    let mut flush = SpaceFlush {
        space,
        pages: start..start + range.pages.0 as u64,
        number: spaces.flushes,
        seen: Vec::new(),
        gone: Vec::new(),
    };
    flush.look(table);
    flush
}
impl SpaceFlush {
    fn look(&mut self, first: Frame) {
        self.seen.clear();
        self.gone = each_page(first, |page, now, _| {
            if self.pages.contains(&page.0) {
                self.seen.push((page, now))
            }
        });
        let ours = &self.pages;
        self.gone
            .retain(|gone| gone.pages.start < ours.end && ours.start < gone.pages.end)
    }
    fn wait(mut self) {
        let mut spaces = spaces();
        if let Some(space) = spaces.there.get_mut(&self.space) {
            if wrong!(AFlushLooksWhenItIsOver) {
                self.look(space.first)
            }
            self.gone.iter().for_each(Gone::is_nobody_elses);
            for (page, was) in self.seen {
                let last = space.flushed.entry(page).or_default();
                // Whoever has waited for a later one has nothing from before that. And what is new since this
                // one began isn't this one's.
                if *last < self.number || wrong!(AnOldFlushBringsItBack) {
                    *last = self.number;
                    let found = entry(space.first, page, as_found);
                    found.expect("it had a table").store(was, Release)
                }
            }
            // One that got its right only after this one had begun still counts.
            let is_over = |page: &Page, raised: &Raised| {
                self.pages.contains(&page.0) && raised.begun < self.number
            };
            space.raised.retain(|page, raised| !is_over(page, raised));
            self.gone.iter().rev().for_each(Gone::forget)
        }
        drop(spaces);
        barrier();
        // Only now, or a CPU could find the old entry once more. And whatever one was doing with that is over
        // once we have had its lock.
        for cpu in &machine().cpus {
            if wrong!(FlushForgetsTheOthers) && cpu.head.id != here() {
                continue;
            }
            let old = |(space, page): &(SpaceId, Page)| {
                *space == self.space && self.pages.contains(&page.0)
            };
            let mut user = lock(cpu);
            user.known.retain(|which, _| !old(which));
            user.again.retain(|which| !old(which));
        }
    }
}

/// # Safety
/// As [`Arch::read_user`].
pub(super) unsafe fn read_user(to: *mut u8, from: UserVa, len: usize) -> usize {
    // SAFETY: the caller's.
    let ours = unsafe { Racy::new(NonNull::new(to).expect("kernel memory"), len) };
    copy(from, len, Access::Read, |program, done| {
        let ours = ours.part(done, program.len());
        program.move_to(&ours.expect("a part of the copy"))
    })
}
/// Whoever looks after this sees what we did before. Two CPUs that publish hear of each other too, which is
/// more than they may count on.
pub(super) fn publish_entries() {
    spaces().publish();
    barrier()
}
/// The entry for `at`, if it's new, allows this access, and nobody has published it yet.
///
/// The lock comes first. Whoever has published it had that too, and does nothing else before.
pub(super) fn unpublished(at: UserVa, access: Access) -> Option<u64> {
    let (first, _) = lock(machine().cpu(here())).active?;
    let _spaces = spaces();
    let says = |side| entry(first, Page::of(at.get()), side).map_or(0, |it| it.load(Acquire));
    let now = says(in_ram);
    let Entry::Page(_, rights) = FakePte::decode(now) else {
        return None;
    };
    let may = match access {
        Access::Read => true,
        Access::Write => rights.write,
        Access::Execute => rights.execute,
    };
    (may && says(as_found) == 0).then_some(now)
}
/// Which frame the program that runs here has at `at`, by its page tables and not by what this CPU remembers. For a test that
/// counts on one.
pub fn frame_at(at: UserVa) -> Option<Frame> {
    let (first, _) = lock(machine().cpu(here())).active?;
    look_up(first, Page::of(at.get()), in_ram).map(|(frame, _)| frame)
}
/// Writes the entry for `at` past the kernel, in the tables of the program that runs here, and every CPU flushes. Returns what it said
/// before. For a test that wants to see what the kernel does about an entry that it never writes itself.
pub fn entry_becomes(at: UserVa, change: impl FnOnce(Entry) -> Entry) -> Entry {
    let active = lock(machine().cpu(here())).active;
    let (first, space) = active.expect("a program runs here");
    let entry = entry(first, Page::of(at.get()), in_ram).expect("there is a table for it");
    let was = FakePte::decode(entry.load(Acquire));
    entry.store(FakePte::encode(change(was)), Release);
    let page = VaRange {
        start: at,
        pages: Pages(1),
    };
    starts_flush((first, space), page).wait();
    was
}
/// Whether this CPU runs what the program that runs here has at `at`, with no kernel that helps if it refuses.
pub fn may_run(at: UserVa) -> bool {
    reach(at.get(), 1, Access::Execute, |_| ()).is_ok()
}
/// The program that runs here has a last page table for `at`. Once this is called, a page is where the name of that table was, and
/// no kernel should ever write one there. For a test that wants to see the kernel stop, also when that program runs no more.
pub fn page_among_tables(at: UserVa) -> impl FnOnce() + 'static {
    let active = lock(machine().cpu(here())).active;
    let (first, _) = active.expect("a program runs here");
    let next = |table: Frame, level| {
        let name = &in_ram(table)[Page::of(at.get()).place(level)];
        let Entry::Table(next) = FakePte::decode(name.load(Acquire)) else {
            panic!("there is no page table for {at:?} yet")
        };
        (name, next)
    };
    let (_, upper) = next(first, 3);
    let (_, middle) = next(upper, 2);
    let (name, last) = next(middle, 1);
    let rights = Rights {
        write: true,
        execute: false,
    };
    move || name.store(FakePte::encode(Entry::Page(last, rights)), Release)
}
/// Whatever this CPU does from now on, it looks for the entry again.
pub(super) fn barrier() {
    lock(machine().cpu(here())).looked.clear()
}
/// Whoever runs it finds out in the page table, and that orders the two.
pub(super) fn publish_code(frame: Frame) {
    // SAFETY: a whole frame each, there for ever, and nobody has a reference to plain bytes in them.
    let page = |at| unsafe { Racy::new(at, PAGE) };
    page(place(frame)).move_to(&page(machine().code_of(frame)))
}
/// # Safety
/// As [`Arch::write_user`].
pub(super) unsafe fn write_user(to: UserVa, from: *const u8, len: usize) -> usize {
    let from = NonNull::new(from.cast_mut()).expect("kernel memory");
    // SAFETY: the caller's.
    let ours = unsafe { Racy::new(from, len) };
    copy(to, len, Access::Write, |program, done| {
        let ours = ours.part(done, program.len());
        ours.expect("a part of the copy").move_to(program)
    })
}
/// As [`Arch::write_user_bytes`]. It needs no promise, because it looks up each page itself.
pub(super) fn write_user_bytes(to: UserVa, from: &[u8]) -> usize {
    copy(to, from.len(), Access::Write, |program, done| {
        program.copy_from(&from[done..][..program.len()])
    })
}
/// How many bytes are left. As on arm64, it goes word by word where the program's address allows it, and else byte
/// by byte. A flush may come between any two, so one copy may have parts of two pages. `piece` gets the program's side of
/// each, and how many bytes came before.
fn copy(program: UserVa, len: usize, access: Access, piece: impl Fn(&Racy<'_>, usize)) -> usize {
    const WORD: usize = size_of::<u64>();
    OneEach::here_is(Place::Copies);
    let mut done = 0;
    while done < len {
        let at = program.get() + done as u64;
        let left = len - done;
        let most = if wrong!(ACopyIsOnePiece) {
            left.min(PAGE - index(at % PAGE as u64))
        } else if left >= WORD && at.is_multiple_of(WORD as u64) {
            WORD
        } else {
            1
        };
        let refused = reach(at, most, access, |program| piece(&program, done)).is_err();
        if refused && !wrong!(ACopyJumpsOverAHole) {
            break;
        }
        done += most;
    }
    len - done
}

pub(super) fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
    let done = tries_u32(at, op);
    if done.is_err() {
        machine().stop_if_held(Host::REFUSES + u64::from(here().0), 1)
    }
    done
}
fn tries_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
    let access = match op {
        UserOp::Load => Access::Read,
        UserOp::CompareAndSwap { .. } => Access::Write,
    };
    if !at.get().is_multiple_of(4) {
        return Err(Refused);
    }
    reach(at.get(), 4, access, |there| {
        let word = there.view::<AtomicU32>(0).expect("four aligned bytes");
        match op {
            UserOp::Load => word.load(Relaxed),
            UserOp::CompareAndSwap { old, new } => word
                .compare_exchange(old, new, SeqCst, SeqCst)
                .unwrap_or_else(|was| was),
        }
    })
}
