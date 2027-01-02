//! A file whose bytes are in the machine's memory: how long it is, and its pages. [`MemObject`] owns both.
//!
//! **One lock says what is the file's.** The length and the pages are behind it together. So whoever finds a page there knows in the same hold that
//! it isn't behind the end.
//!
//! **Whoever writes or cuts has the file's turn** until that is over. So the end is found and written in one turn, and two who write there
//! never write over each other. Whoever reads takes no turn. It may see half of a write that goes on beside it, as on Linux.
//!
//! **A page's bytes are there before the file is so long.** And behind the end there are only zeros, or whatever a mapping has left there. So whoever
//! makes a file longer first clears the rest of its last page.
//!
//! **A page that somebody has mapped stands only in page tables,** and in no memory's list. The file alone keeps it, and the mapping keeps the
//! file. So whoever takes a mapping away flushes before it lets go of the file. Whoever touches a page asks the file in the same hold of the
//! memory's list in which the entry goes in, and the file says no behind its end.
//!
//! **A private mapping** shows the same pages, and no entry there allows a write. Whoever writes gets a copy, and that stands in the memory's list. A
//! cut takes the copies behind the new end too, and can't wait for memory. So no two memories share a list that has any, and a fork makes one for the
//! child. At its end the child asks each such file how long it is: a cut may have been there before the child had anything.
//!
//! **A cut** first makes the file shorter, in one hold, and from then on nobody finds a page behind the end. Then it goes over all memories, from
//! the newest to the oldest, and takes the entries out. So it meets none that was made after it began, and those need no visit: they ask for the new length. In
//! each memory it has the `change`, so no mapping moves away from it, and it flushes. Only then do the pages go, and only then the turn.
//! So nobody makes the file longer again while a program could still see what was cut away.
//!
//! **A page takes its room before its frame,** and gives it back with it: [`TreeRoom`].
use crate::{
    AccessError, Counted, Held, Map, MemObject, NoMemory, PageNr, PageRef, Pooled, Ref, Space, Sys,
    TakeError, Tally,
    frames::{Need, Nr},
    list::{List, PageSlot, SLOTS},
    object::{Back, Brings, NewBlock},
    space::BlockNr,
    tally::takes,
};
use carrick_arch::{Arch, Frame, PAGE, Pages};
use carrick_sync::{
    At, AtomU64, Current, Drain, Ended, Killed, Law, Level, Locked, MayAllocate, MayWaitForever,
    Mutex, PagesL, PositionL, SizeL, StreamL, Until,
};
use carrick_wire::{Racy, Ticks, check, index, must, stop, wrong};
use core::{
    mem,
    ops::Range,
    sync::atomic::Ordering::{Acquire, Relaxed, Release},
};

/// How much room a tree of files has, and how much of it is taken. Each page of its files takes one place, from the moment before it gets
/// its frame until it goes.
///
/// **All files in memory together take at most seven eighths of the machine's memory,** also if their trees have no limit. So there is always some
/// left to run a program that removes one. Here the lists of their pages count too, each as a page, and in a tree they don't: a program sees that
/// number, and expects one for each page. The names and records of a tree count here as well, as the frames that they would fill:
/// [`Purse::of_files`](crate::Purse::of_files).
pub struct TreeRoom<S: Sys> {
    taken: S::U64,
    /// `None` if nobody has set a limit.
    most: Option<Pages>,
}
impl<S: Sys> Pooled for TreeRoom<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        let left = self.taken.load(Relaxed);
        check(left == 0, "a tree has gone, and its files still take room")
    }
}
impl<S: Sys> TreeRoom<S> {
    /// Whoever makes a tree says how much may be in it, or that there is no limit.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        most: Option<Pages>,
    ) -> Result<Ref<TreeRoom<S>>, TakeError> {
        let taken = S::U64::new(0);
        Ref::new(at, &S::memory().rooms, TreeRoom { taken, most })
    }
    /// So many pages are taken. It may be old as soon as this has answered.
    pub fn taken(&self) -> Pages {
        Pages(index(self.taken.load(Relaxed)))
    }
    pub fn most(&self) -> Option<Pages> {
        self.most
    }
    /// So many pages may all files in memory take together.
    pub fn of_all() -> Pages {
        let all = S::memory().frames.all().0;
        Pages(all.saturating_sub(all / 8))
    }
    /// So many pages and lists of pages do all files in memory have together. It may be old as soon as this has answered.
    pub fn taken_of_all() -> Pages {
        Pages(index(S::memory().in_files.load(Relaxed)))
    }
    /// Room for what a page `lacks`: see [`many`](Self::many).
    fn one(&self, lacks: Lacks) -> Option<NewRoom<'_, S>> {
        self.many(lacks.takes())
    }
    /// Room for all of these, if there is enough in the tree and in the machine, and otherwise for none. Two CPUs never get the last place both.
    fn many(&self, places: Places) -> Option<NewRoom<'_, S>> {
        let most = self.most.unwrap_or(Pages(usize::MAX));
        if !takes::<S>(&self.taken, places.pages.0, most.0) {
            return None;
        }
        let (all, some) = (&S::memory().in_files, places.in_all().0);
        if wrong!(EachTreeHasAllForItself) && self.taken() <= TreeRoom::<S>::of_all() {
            all.add(some as u64, Relaxed);
        } else if !takes::<S>(all, some, TreeRoom::<S>::of_all().0) {
            let back = if wrong!(ATreeGetsOnePlaceBack) {
                1
            } else {
                places.pages.0
            };
            self.taken.sub(back as u64, Relaxed);
            return None;
        }
        Some(NewRoom {
            room: self,
            takes: places,
        })
    }
    /// Whether there is room for what a page `lacks` just now.
    fn has_any(&self, lacks: Lacks) -> bool {
        let all = TreeRoom::<S>::taken_of_all().0;
        self.most.is_none_or(|most| self.taken() < most)
            && all.saturating_add(lacks.takes().in_all().0) <= TreeRoom::<S>::of_all().0
    }
    fn gives(&self, back: Places) {
        if wrong!(APageKeepsItsRoom) {
            return;
        }
        self.taken.sub(back.pages.0 as u64, Relaxed);
        S::memory().in_files.sub(back.in_all().0 as u64, Relaxed);
    }
}
/// So many places in the room: one for each page, and one for each list of pages.
#[derive(Clone, Copy)]
struct Places {
    pages: Pages,
    lists: Pages,
}
impl Places {
    const NONE: Places = Places {
        pages: Pages(0),
        lists: Pages(0),
    };
    /// What counts in the machine. In a tree it's only the pages.
    fn in_all(self) -> Pages {
        if wrong!(AListTakesNoRoom) {
            return self.pages;
        }
        self.frames()
    }
    fn frames(self) -> Pages {
        Pages(self.pages.0.saturating_add(self.lists.0))
    }
    fn more(&mut self, new: Places) {
        self.pages.0 = self.pages.0.saturating_add(new.pages.0);
        self.lists.0 = self.lists.0.saturating_add(new.lists.0)
    }
    fn fewer(&mut self, gone: Places) {
        let pages = self.pages.0.checked_sub(gone.pages.0);
        self.pages.0 = must(pages, "a page goes that took no room");
        let lists = self.lists.0.checked_sub(gone.lists.0);
        self.lists.0 = must(lists, "a list goes that took no room")
    }
}
/// Room for a page that isn't in a file yet, and for its list. It goes back, but for what the file [keeps](Has::brings).
struct NewRoom<'a, S: Sys> {
    room: &'a TreeRoom<S>,
    takes: Places,
}
impl<S: Sys> Drop for NewRoom<'_, S> {
    fn drop(&mut self) {
        self.room.gives(self.takes)
    }
}
/// The room that a file's pages take. It goes back with the file.
struct Takes<S: Sys> {
    room: Ref<TreeRoom<S>>,
    has: Places,
}
impl<S: Sys> Takes<S> {
    fn more(&mut self, new: &mut NewRoom<'_, S>, keeps: Places) {
        new.takes.fewer(keeps);
        self.has.more(keeps)
    }
    /// The pages have left the file, and still have their frames. So their room stays taken until [those go](Gone::go).
    fn fewer(&mut self, gone: Places) {
        self.has.fewer(gone);
        if wrong!(RoomGoesBeforeItsPages) {
            self.room.gives(gone)
        }
    }
}
impl<S: Sys> Drop for Takes<S> {
    fn drop(&mut self) {
        self.room.gives(self.has)
    }
}

/// Where bytes go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteAt {
    Place(
        /// Bare: a place in the file.
        u64,
    ),
    /// Wherever that is by then.
    End,
}
/// What a write has done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// Bare: the place in the file behind the last byte.
    pub end: u64,
    /// Bare: so many bytes are in.
    pub count: usize,
}
/// What somebody looks for in a file: [`MemObject::finds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sought {
    Bytes,
    /// A place that nobody has written to, also if there is room for it. The end of a file counts as one.
    AHole,
}
/// Room for bytes that come later: [`MemObject::keeps_room`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeptRoom {
    /// Bare: a place in the file.
    pub from: u64,
    /// Bare: a count of bytes.
    pub len: u64,
    /// Bare: a file's length in bytes. It gets no longer than that, and if it's longer already, it stays so.
    pub most: u64,
    pub end: Grows,
}
/// Whether a file gets longer with the room behind its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grows {
    Yes,
    No,
}
/// Why nothing has been written.
#[derive(Debug)]
pub enum WriteEnd {
    /// The tree is full, or the machine.
    NoRoom,
    /// It begins where no byte may be.
    TooLarge,
    /// It was killed, or whatever else it waits for, while somebody else had the turn.
    Ended(Ended),
    /// The bytes can't be had.
    Memory(AccessError),
}
impl From<TakeError> for WriteEnd {
    fn from(why: TakeError) -> WriteEnd {
        match why {
            TakeError::NoMemory => WriteEnd::NoRoom,
            TakeError::Killed(killed) => WriteEnd::Ended(Ended::Killed(killed)),
        }
    }
}
impl From<NoMemory> for WriteEnd {
    fn from(_: NoMemory) -> WriteEnd {
        WriteEnd::NoRoom
    }
}
impl From<Killed> for WriteEnd {
    fn from(killed: Killed) -> WriteEnd {
        WriteEnd::Ended(Ended::Killed(killed))
    }
}
impl From<Ended> for WriteEnd {
    fn from(why: Ended) -> WriteEnd {
        WriteEnd::Ended(why)
    }
}
/// Gives the next bytes of a write: fills all of it, or says how many are in and why no more.
pub type NextBytes<'a, S> = dyn FnMut(&mut At<'_, StreamL>, &Current<'_, S>, &Racy<'_>) -> (usize, Result<(), AccessError>)
    + 'a;

/// A piece of a file, for whoever reads.
pub enum Piece<'a> {
    /// A program may write there at the same moment.
    Bytes(Racy<'a>),
    /// Nobody has written there.
    Zeros(
        /// Bare: a file's bytes, and all are 0.
        &'static [u8],
    ),
}
/// Takes one piece after the other.
pub type NextPiece<'a, S> =
    dyn FnMut(&mut At<'_, StreamL>, &Current<'_, S>, Piece<'_>) -> Result<(), AccessError> + 'a;
/// Bare: so many bytes, at most a page's, and all are 0.
fn zeros(count: usize) -> &'static [u8] {
    static ZEROS: [u8; PAGE] = [0; PAGE];
    must(ZEROS.get(..count), "it's at most a page")
}

/// How long a file is, and will be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    /// Bare: a file's length in bytes.
    pub from: u64,
    /// Bare: a file's length in bytes.
    pub to: u64,
    pub mapped: Maps,
}
/// Whether a program has a part of the file mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Maps {
    Nobody,
    Somebody,
}
/// Whether a page was there before somebody touched it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Came {
    Before,
    Now,
}
/// Why a touch gets no page.
pub(crate) enum NoFilePage {
    PastTheEnd,
    /// The tree is full, or the machine.
    NoRoom,
    /// This has to be there first.
    Lacks {
        page: bool,
        block: bool,
    },
}
/// Why a file is as long as before.
#[derive(Debug)]
pub enum CutEnd<R> {
    /// The look has said so.
    Refused(R),
    TooLarge,
    Ended(Ended),
}

/// A file's pages: so many, and the one that a place is in.
///
/// Bare: a place in a file, and one in a page.
fn page_of(place: u64) -> (PageNr, usize) {
    (PageNr(place / PAGE as u64), index(place % PAGE as u64))
}
/// The pages from `from` to `to`, block by block: the first of each part, and the one behind it.
fn blocks(from: PageNr, to: PageNr) -> impl Iterator<Item = (PageNr, PageNr)> {
    let mut next = from;
    core::iter::from_fn(move || {
        let from = next;
        next = BlockNr::of_page(from).0.next().page(0).min(to);
        (from < to).then_some((from, next))
    })
}
/// A page that comes with bytes.
fn its_own<S: Sys>(page: Counted<S>) -> PageSlot<S> {
    PageSlot::new(PageRef::Everybodys(page))
}
/// What ends a wait for the file's turn.
fn hears(until: Until) -> Until {
    if wrong!(AWaitForTheTurnIsDeaf) {
        return Until::default();
    }
    until
}
/// So many pages go in one hold of the lock.
const IN_ONE_HOLD: usize = 64;
/// After so many pages a long read or write gives way once.
const IN_ONE_STRETCH: usize = 64;

pub(crate) struct Data<S: Sys> {
    pub(crate) nr: Nr,
    /// Whoever writes or cuts.
    turn: Mutex<(), SizeL, S>,
    /// The file's length in bytes. It changes only in a hold of `has`, and `len_in` asks for it there. Without one it's for a look only.
    len: S::U64,
    has: Locked<Has<S>, PagesL, S>,
    /// So many mappings show it, or parts of one. The first one comes under the lock of `has`, so a look at a cut knows of it. Whoever makes
    /// another out of one that is there needs no lock, and whoever lets go of one has flushed before.
    mapped: S::U64,
    /// When a program last touched one of its pages to write there through a mapping. It changes only in a hold of `has`.
    touched: Latest<S::U64>,
    room: Ref<TreeRoom<S>>,
}
/// What the counter said at the latest of many moments, and 0 if there was none. It only grows, whatever becomes of the wall clock.
struct Latest<N>(N);
impl<N: AtomU64> Latest<N> {
    /// Nobody else does this meanwhile. But what this CPU's counter says may be a little less than what the last one's said.
    fn hears(&self, Ticks(now): Ticks) {
        // Whoever looks has no lock, and wants no more than the number.
        if now > self.0.load(Relaxed) || wrong!(AnOlderTouchComesBack) {
            self.0.store(now, Relaxed)
        }
    }
    fn get(&self) -> Ticks {
        Ticks(self.0.load(Relaxed))
    }
}
/// Why somebody asks for the file's own page.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Touches {
    Reads,
    /// Also for a copy that only its program sees.
    Copies,
    Writes,
}
struct Has<S: Sys> {
    all: Map<BlockNr, List<S>, S>,
    /// The pages and their lists, for the container whose program has made the file.
    held: Option<Held<S>>,
    takes: Takes<S>,
}
impl<S: Sys> Law for Has<S> {
    /// Nobody waits for a page or a length.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What one look at a block has found.
enum Searched {
    At(PageNr),
    /// Nothing there. It goes on from this page.
    OnFrom(PageNr),
    /// There is no more of it in the whole file.
    NoMore,
}
/// What a place without a page needs for one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lacks {
    APage,
    AListToo,
}
impl Lacks {
    fn takes(self) -> Places {
        Places {
            pages: Pages(1),
            lists: Pages(usize::from(self == Lacks::AListToo)),
        }
    }
}
impl<S: Sys> Has<S> {
    /// For one more, so it stays while that one copies.
    fn page(&self, nr: PageNr) -> Result<Option<Counted<S>>, NoMemory> {
        let (block, place) = BlockNr::of_page(nr);
        let list = self.all.get(&block);
        let slot = list.and_then(|list| list.slots().get(place));
        slot.and_then(PageSlot::for_one_more).transpose()
    }
    fn frame(&self, nr: PageNr) -> Option<Frame> {
        let (block, place) = BlockNr::of_page(nr);
        self.all.get(&block)?.slots().get(place)?.frame()
    }
    /// What a new page there takes.
    fn lacks(&self, nr: PageNr) -> Lacks {
        match self.all.get(&BlockNr::of_page(nr).0) {
            Some(_) => Lacks::APage,
            None => Lacks::AListToo,
        }
    }
    /// A page of zeros comes to a place where none is.
    ///
    /// Of `list` and `room` it takes what the file still lacks.
    fn brings(
        &mut self,
        nr: PageNr,
        page: Counted<S>,
        list: &mut Option<NewBlock<S>>,
        room: &mut NewRoom<'_, S>,
        of: fn(Counted<S>) -> PageSlot<S>,
    ) {
        let (block, place) = BlockNr::of_page(nr);
        let lacks = self.lacks(nr);
        if lacks == Lacks::AListToo {
            let NewBlock(room, list) = must(list.take(), "whoever brings a page has looked");
            let old = self.all.insert(room, block, list);
            check(old.is_none(), "PAGE: a block takes the place of another")
        }
        if let Some(held) = self
            .held
            .as_mut()
            .filter(|_| !wrong!(AFilesPageIsntCounted))
        {
            held.more(lacks.takes().frames())
        }
        let slots = self.all.get_mut(&block).and_then(List::slots_mut);
        let slot = must(
            slots.and_then(|slots| slots.get_mut(place)),
            "a block has a place for it",
        );
        self.takes.more(room, lacks.takes());
        check(
            slot.frame().is_none(),
            "PAGE: a file has two pages for one place",
        );
        *slot = of(page)
    }
    /// The page there isn't only room any more.
    fn has_bytes_now(&mut self, nr: PageNr) {
        let (block, place) = BlockNr::of_page(nr);
        let slots = self.all.get_mut(&block).and_then(List::slots_mut);
        if let Some(slot) = slots.and_then(|slots| slots.get_mut(place)) {
            slot.has_bytes_now()
        }
    }
    /// From this page on, and no farther than to the end of a block. It looks at each of its places.
    fn searched(&self, from: PageNr, sought: Sought) -> Searched {
        let (block, place) = BlockNr::of_page(from);
        let (block, place, list) = match (self.all.starting_at(&block), sought) {
            (Some((nr, list)), _) if *nr == block => (block, place, list),
            (_, Sought::AHole) => return Searched::At(from),
            (Some((nr, list)), Sought::Bytes) => (*nr, 0, list),
            (None, Sought::Bytes) => return Searched::NoMore,
        };
        let mut places = list.slots().iter().enumerate().skip(place);
        let found = places.find(|(_, slot)| {
            S::step();
            slot.has_bytes() == (sought == Sought::Bytes)
        });
        match found {
            Some((nth, _)) => Searched::At(block.page(nth)),
            None => Searched::OnFrom(block.next().page(0)),
        }
    }
    /// What the places from `from` to `to` lack, which are in one block.
    fn lack(&self, from: PageNr, to: PageNr) -> Places {
        let (block, place) = BlockNr::of_page(from);
        let many = Pages(index(to.0 - from.0));
        let Some(list) = self.all.get(&block) else {
            return Places {
                pages: many,
                lists: Pages(1),
            };
        };
        let slots = list.slots().iter().skip(place).take(many.0);
        let lacking = slots
            .inspect(|_| S::step())
            .filter(|slot| slot.frame().is_none());
        Places {
            pages: Pages(lacking.count()),
            lists: Pages(0),
        }
    }
    /// What is behind the end in its last page is zeros from now on, as far as `to`.
    ///
    /// Bare: a file's length in bytes, and a place in the file.
    fn clears(&mut self, end: u64, to: u64) {
        let (nr, start) = page_of(end);
        let to = match page_of(to) {
            (last, within) if last == nr => within,
            _ => PAGE,
        };
        if start == 0 || to <= start || wrong!(TheOldRestShowsAgain) {
            return;
        }
        let (block, place) = BlockNr::of_page(nr);
        let slot = (self.all.get(&block)).and_then(|list| list.slots().get(place));
        if let Some(bytes) = slot.and_then(PageSlot::bytes) {
            let rest = must(bytes.part(start, to - start), "it's inside of the page");
            rest.copy_from(zeros(to - start))
        }
    }
    /// The page that a write has brought, and that nobody has found. Its room stays taken until it's on its way back.
    fn gives_up(&mut self, nr: PageNr) -> Option<(PageSlot<S>, Option<List<S>>, Places)> {
        let (block, place) = BlockNr::of_page(nr);
        let list = self.all.get_mut(&block)?;
        let slot = mem::replace(list.slots_mut()?.get_mut(place)?, PageSlot::empty());
        slot.frame()?;
        let list = if list.is_empty() {
            self.all.remove(&block)
        } else {
            None
        };
        let took = Places {
            pages: Pages(1),
            lists: Pages(usize::from(
                list.is_some() && !wrong!(AWriteOfNothingKeepsAPlace),
            )),
        };
        self.fewer(took);
        Some((slot, list, took))
    }
    /// Some of the pages from this one on leave the file, into `gone`. All of them have, if it says that none did.
    fn lets_go(&mut self, from: PageNr, gone: &mut Gone<S>) -> Pages {
        let (block, place) = BlockNr::of_page(from);
        let mut whole = block;
        if place > 0 {
            // The page in front of it stays, and so does this list.
            whole = block.next();
            let mut some = Pages(0);
            let list = self.all.get_mut(&block);
            let slots = list.map(|list| must(list.slots_mut(), "a file has its lists for itself"));
            let behind = slots.into_iter().flatten().skip(place);
            let pages = behind.inspect(|_| S::step());
            let pages = pages.filter(|page| page.frame().is_some());
            for (to, page) in gone.some.iter_mut().zip(pages) {
                mem::swap(to, page);
                some.0 += 1
            }
            if some > Pages(0) {
                let took = Places {
                    pages: some,
                    lists: Pages(0),
                };
                self.fewer(took);
                gone.room = took;
                return some;
            }
        }
        let Some((nr, _)) = self.all.starting_at(&whole) else {
            return Pages(0);
        };
        let nr = *nr;
        let list = must(self.all.remove(&nr), "it was there just now");
        let pages = list.slots().iter().inspect(|_| S::step());
        let took = Places {
            pages: Pages(pages.filter(|page| page.frame().is_some()).count()),
            lists: Pages(1),
        };
        self.fewer(took);
        gone.room = took;
        gone.list = Some(list);
        took.frames()
    }
    fn fewer(&mut self, gone: Places) {
        self.takes.fewer(gone);
        if let Some(held) = self
            .held
            .as_mut()
            .filter(|_| !wrong!(AFilesPageIsntCounted))
        {
            held.fewer(gone.frames())
        }
    }
}
/// What has left a file. Whoever has it lets go of it without the lock.
struct Gone<S: Sys> {
    /// All pages of a block.
    list: Option<List<S>>,
    /// Or some.
    some: [PageSlot<S>; IN_ONE_HOLD],
    /// So much room they still take.
    room: Places,
}
impl<S: Sys> Gone<S> {
    /// First the frames are on their way back, and then their room is free. Whoever takes that room and finds no frame waits for those, and hears
    /// of no lack of memory. They are free at this CPU's next drain point, so for a moment files may have a little more than their share.
    fn go(&mut self, room: &TreeRoom<S>) {
        self.list = None;
        for page in &mut self.some {
            *page = PageSlot::empty()
        }
        let took = mem::replace(&mut self.room, Places::NONE);
        if !wrong!(RoomGoesBeforeItsPages) {
            room.gives(took)
        }
    }
}

impl<S: Sys> Data<S> {
    pub(crate) fn new(room: Ref<TreeRoom<S>>, for_whom: Option<&Ref<Tally<S>>>) -> Data<S> {
        let has = Has {
            all: Map::new(),
            held: for_whom.map(|tally| Held::nothing(tally.clone())),
            takes: Takes {
                room: room.clone(),
                has: Places::NONE,
            },
        };
        Data {
            nr: Nr::new::<S>(),
            turn: Mutex::new(()),
            len: S::U64::new(0),
            has: Locked::new(has),
            mapped: S::U64::new(0),
            touched: Latest(S::U64::new(0)),
            room,
        }
    }
    /// Bare: a file's length in bytes.
    fn len<H: Level>(&self, at: &mut At<'_, H>) -> u64 {
        self.has.with(at, |has, _| self.len_in(has))
    }
    /// The same for whoever has the hold, in which nobody else changes it.
    ///
    /// Bare: a file's length in bytes.
    fn len_in(&self, _: &Has<S>) -> u64 {
        self.len.load(Relaxed)
    }
    /// Bare: a file's length in bytes.
    fn ends_at(&self, _: &mut Has<S>, len: u64) {
        self.len.store(len, Release)
    }
    /// So many pages are in front of the end.
    fn pages(&self, has: &Has<S>) -> PageNr {
        PageNr(self.len_in(has).div_ceil(PAGE as u64))
    }
    /// The bytes from `start` to `end` are in. If the file ended before those, what is between is zeros.
    ///
    /// Bare: places in the file.
    fn grows(&self, has: &mut Has<S>, start: u64, end: u64) {
        let len = self.len_in(has);
        if start > len {
            has.clears(len, start)
        }
        self.ends_at(has, len.max(end))
    }
    /// See [`MemObject::read`].
    ///
    /// Bare: a place in the file, and counts of bytes.
    fn read(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        from: u64,
        wanted: usize,
        to: &mut NextPiece<'_, S>,
    ) -> Result<usize, AccessError> {
        let (mut done, mut pages) = (0, 0);
        while done < wanted {
            let Some(place) = from.checked_add(done as u64) else {
                break;
            };
            let (nr, start) = page_of(place);
            // The length and the page in one hold, so this page isn't behind the end.
            let (len, page) = self.has.with(at, |has, _| (self.len_in(has), has.page(nr)));
            let Some(left) = len.checked_sub(place).filter(|left| *left > 0) else {
                break;
            };
            let left = if wrong!(ReadGoesToTheEndOfThePage) {
                PAGE
            } else {
                usize::try_from(left).unwrap_or(usize::MAX)
            };
            let some = left.min(PAGE - start).min(wanted - done);
            let page = page.map_err(|NoMemory| AccessError::NoMemory)?;
            let piece = match &page {
                Some(page) => {
                    let bytes = page.bytes().part(start, some);
                    Piece::Bytes(must(bytes, "it's inside of the page"))
                }
                None => Piece::Zeros(zeros(some)),
            };
            to(at, me, piece)?;
            drop(page);
            done += some;
            pages += 1;
            if me.word().alive().is_err() && !wrong!(ALongReadIsDeaf) {
                break;
            }
            if pages % IN_ONE_STRETCH == 0 && !wrong!(ALongReadKeepsItsCpu) {
                S::pauses(&mut at.lend())
            }
        }
        Ok(done)
    }
    /// See [`MemObject::turn`].
    fn write_turn<R, H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
        f: impl FnOnce(&WriteTurn<'_, S>, &mut At<'_, SizeL>) -> R,
    ) -> Result<R, Ended> {
        let early = wrong!(TheEndIsFoundBeforeTheTurn).then(|| self.len(at));
        self.turn.with(at, me, hears(until), |(), at| {
            f(&WriteTurn { data: self, early }, at)
        })
    }
    /// See [`WriteTurn::writes`].
    ///
    /// Bare: a place in the file that is the longest that it may be, and a count of bytes.
    fn write(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        (to, most, len): (WriteAt, u64, usize),
        early: Option<u64>,
        begins: &mut dyn FnMut(&mut At<'_, StreamL>),
        from: &mut NextBytes<'_, S>,
    ) -> Result<Written, WriteEnd> {
        let begin = match to {
            WriteAt::Place(place) => place,
            WriteAt::End => early.unwrap_or_else(|| self.len(at)),
        };
        if len == 0 {
            return Ok(Written {
                end: begin,
                count: 0,
            });
        }
        let room = most.min(MemObject::<S>::LONGEST).checked_sub(begin);
        let room = room.filter(|room| *room > 0).ok_or(WriteEnd::TooLarge)?;
        let len = usize::try_from(room).map_or(len, |room| room.min(len));
        begins(at);
        let (mut count, mut pages) = (0, 0);
        while count < len {
            let place = begin + count as u64;
            let (nr, start) = page_of(place);
            let some = (len - count).min(PAGE - start);
            let (copied, end) = self.writes(at, me, nr, start..start + some, from);
            count += if wrong!(AShortSourceCountsAsWhole) {
                some
            } else {
                copied
            };
            if let Err(why) = end {
                if count == 0 {
                    return Err(why);
                }
                break;
            }
            // Whoever gives the bytes has no more. That's so if they come from a file which ends before it was to.
            if copied < some && !wrong!(AShortSourceCountsAsWhole) {
                break;
            }
            pages += 1;
            if me.word().alive().is_err() && !wrong!(ALongWriteIsDeaf) {
                break;
            }
            if pages % IN_ONE_STRETCH == 0 {
                S::pauses(&mut at.lend())
            }
        }
        let end = if wrong!(AWriteEndsWhereItBegan) {
            begin
        } else {
            begin + count as u64
        };
        Ok(Written { end, count })
    }
    /// One page's part of a write, with the turn. Says how much is in, and why no more. Whatever is in belongs to the file already.
    ///
    /// The page comes first, and the bytes go right into it. So they are copied once, also if a program touches the same page meanwhile. Behind
    /// the end nobody finds it before the length says so.
    ///
    /// Bare: a place in the page, and a count of bytes.
    fn writes(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        nr: PageNr,
        within: Range<usize>,
        from: &mut NextBytes<'_, S>,
    ) -> (usize, Result<(), WriteEnd>) {
        let (page, came) = match self.page_for_a_write(at, nr) {
            Ok(page) => page,
            Err(why) => return (0, Err(why)),
        };
        let start = (nr.0 * PAGE as u64) + within.start as u64;
        if wrong!(TheLengthComesBeforeTheBytes) {
            self.has.with(at, |has, _| {
                self.grows(has, start, start + within.len() as u64)
            })
        }
        let bytes = page.bytes().part(within.start, within.len());
        let (copied, end) = from(at, me, &must(bytes, "it's inside of the page"));
        drop(page);
        let gone = self.has.with(at, |has, _| {
            if copied > 0 {
                has.has_bytes_now(nr);
                self.grows(has, start, start + copied as u64);
                return None;
            }
            // Of a page with nothing in it nobody hears, and the hole stays one. But in front of the end a program that maps the file may have it by now.
            // Whoever maps it later finds the hole.
            let has_it = nr < self.pages(has) && self.maps() == Maps::Somebody;
            let goes = came == Came::Now && !has_it && !wrong!(AWriteOfNothingLeavesAPage);
            goes.then(|| has.gives_up(nr)).flatten()
        });
        if let Some((page, list, took)) = gone {
            drop((page, list));
            self.room.gives(took)
        }
        (copied, end.map_err(WriteEnd::Memory))
    }
    /// The page there, and if there is none, one of zeros comes.
    fn page_for_a_write(
        &self,
        at: &mut At<'_, StreamL>,
        nr: PageNr,
    ) -> Result<(Counted<S>, Came), WriteEnd> {
        let (there, lacks) = self.has.with(at, |has, _| (has.page(nr), has.lacks(nr)));
        if let Some(page) = there? {
            return Ok((page, Came::Before));
        }
        // Its room comes first and goes last, also if nobody needs the page after all.
        let mut room = self.room.one(lacks).ok_or(WriteEnd::NoRoom)?;
        let mut page = Some(S::memory().frames.take(at)?);
        let mut list = match lacks {
            Lacks::APage => None,
            Lacks::AListToo => Some(NewBlock::take(at, Need::CanDoWithout)?),
        };
        // Whoever has touched the file meanwhile may have brought one, or its list. Then this takes that, and its own go back after the hold.
        self.has.with(at, |has, _| {
            if let Some(page) = has.page(nr)? {
                return Ok((page, Came::Before));
            }
            let page = must(page.take(), "it's there");
            has.brings(nr, page, &mut list, &mut room, its_own);
            Ok((must(has.page(nr)?, "it has just come"), Came::Now))
        })
    }
    /// Takes the pages from `first` on out of every memory. When it returns, no CPU uses any of them.
    ///
    /// This needs no memory, and goes to its end, also after a kill: half a cut would show a program what isn't the file's any more.
    fn leaves_all_memories(&self, at: &mut At<'_, SizeL>, me: &Current<'_, S>, first: PageNr) {
        let mut last: Option<Ref<Space<S>>> = None;
        loop {
            let next = S::memory().spaces.before(&mut at.lend(), last.as_ref());
            // It may be the last one that has this memory. That ends after the cut, or whoever waits for the turn waits for it too.
            if let Some(last) = last.take() {
                if wrong!(AMemoryEndsInsideOfACut) {
                    drop(last)
                } else {
                    Ref::ends_later::<S>(last)
                }
            }
            let Some(space) = next else { return };
            space.loses(at, me, self, first);
            last = Some(space)
        }
    }
    fn maps(&self) -> Maps {
        // Acquire: whoever has let go of the last one had flushed before.
        if self.mapped.load(Acquire) > 0 {
            Maps::Somebody
        } else {
            Maps::Nobody
        }
    }
    /// One more mapping shows it, and none has to before this.
    pub(crate) fn is_mapped<H: Level>(&self, at: &mut At<'_, H>) {
        self.has.with(at, |_, _| {
            self.mapped.add(1, Relaxed);
        })
    }
    /// One more, made from one that is there.
    pub(crate) fn is_mapped_again(&self) {
        self.mapped.add(1, Relaxed);
    }
    /// One fewer. No CPU uses any of its entries.
    pub(crate) fn isnt_mapped(&self) {
        // Release: see `cut`.
        self.mapped.sub(1, Release);
    }
    /// The page for an entry of a memory whose list is held. It counts nobody: the mapping keeps the file, and the file the page.
    ///
    /// If there is none yet, one of zeros comes from `brings`, and if that isn't enough, nothing has changed.
    pub(crate) fn touch<H: Level>(
        &self,
        at: &mut At<'_, H>,
        nr: PageNr,
        touches: Touches,
        brings: Brings<'_, S>,
    ) -> Result<(Frame, Came), NoFilePage> {
        self.has.with(at, |has, _| {
            if nr >= self.pages(has) && !wrong!(ATouchDoesntAskForTheEnd) {
                return Err(NoFilePage::PastTheEnd);
            }
            if let Some(frame) = has.frame(nr) {
                // A page that was only room has bytes from its first touch on, also if that only reads.
                has.has_bytes_now(nr);
                self.hears_of(touches);
                return Ok((frame, Came::Before));
            }
            let lacks = has.lacks(nr);
            if !self.room.has_any(lacks) {
                return Err(NoFilePage::NoRoom);
            }
            let page = brings.pages.left() == Pages(0);
            let block = lacks == Lacks::AListToo;
            if page || block && brings.block.is_none() {
                return Err(NoFilePage::Lacks { page, block });
            }
            let mut room = self.room.one(lacks).ok_or(NoFilePage::NoRoom)?;
            let page = must(brings.pages.next(), "it's there");
            has.brings(nr, page, brings.block, &mut room, its_own);
            self.hears_of(touches);
            Ok((must(has.frame(nr), "it has just come"), Came::Now))
        })
    }
    /// In a hold of `has`, so two CPUs never do this at once.
    fn hears_of(&self, touches: Touches) {
        let writes = match touches {
            Touches::Reads => false,
            Touches::Copies => wrong!(ACopyIsAWriteToTheFile),
            Touches::Writes => !wrong!(AWriteThroughAMappingHasNoTime),
        };
        if !writes {
            return;
        }
        self.touched.hears(S::A::now())
    }
    /// The first page that is behind its end.
    pub(crate) fn end<H: Level>(&self, at: &mut At<'_, H>) -> PageNr {
        self.has.with(at, |has, _| self.pages(has))
    }
    /// Which pages from `first` on are there, one for each place.
    pub(crate) fn those_there<H: Level>(
        &self,
        at: &mut At<'_, H>,
        first: PageNr,
        frames: &mut [Option<Frame>],
    ) {
        self.has.with(at, |has, _| {
            let left = self.pages(has).0.saturating_sub(first.0);
            let left = usize::try_from(left).unwrap_or(usize::MAX);
            // Side by side in a file may be in two of its blocks.
            let mut done = 0;
            while let Some(rest) = frames.get_mut(done..).filter(|rest| !rest.is_empty()) {
                let (block, place) = BlockNr::of_page(first.behind(Pages(done)));
                let many = rest.len().min(SLOTS - place);
                let slots = has.all.get(&block);
                let slots = slots.and_then(|list| list.slots().get(place..));
                let slots = slots.unwrap_or_default().iter().take(many);
                // While a cut goes on there are pages behind the end. It may have been at this memory already, and then nobody would take them out.
                let left = if wrong!(NeighboursComeFromBehindTheEnd) {
                    usize::MAX
                } else {
                    left
                };
                let places = rest.iter_mut().take(left.saturating_sub(done));
                for (frame, slot) in places.zip(slots) {
                    S::step();
                    // Where there is only room, whoever writes has to touch it, so that it's bytes from then on.
                    let is_shown = slot.has_bytes() || wrong!(ANeighbourMayBeOnlyRoom);
                    *frame = slot.frame().filter(|_| is_shown)
                }
                done += many
            }
        })
    }
    /// See [`MemObject::finds`].
    ///
    /// Bare: places in the file.
    fn finds(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        from: u64,
        sought: Sought,
    ) -> Option<u64> {
        let mut nr = page_of(from).0;
        loop {
            let look = |has: &mut Has<S>, _: &mut At<'_, PagesL>| {
                (self.len_in(has), has.searched(nr, sought))
            };
            let (len, searched) = self.has.with(at, look);
            if from >= len {
                return None;
            }
            let starts = |nr: PageNr| from.max(nr.0 * PAGE as u64);
            let found = match searched {
                Searched::At(nr) => Some(starts(nr)),
                Searched::OnFrom(next) if starts(next) < len && me.word().alive().is_ok() => {
                    nr = next;
                    S::pauses(&mut at.lend());
                    continue;
                }
                Searched::OnFrom(_) | Searched::NoMore => None,
            };
            let found = found.filter(|place| *place < len || wrong!(AHoleMayBeBehindTheEnd));
            return match sought {
                Sought::Bytes => found,
                Sought::AHole => Some(found.unwrap_or(len)),
            };
        }
    }
    /// See [`MemObject::keeps_room`].
    fn keeps_room(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        room: KeptRoom,
        until: Until,
        then: impl FnOnce(&mut At<'_, SizeL>),
    ) -> Result<(), WriteEnd> {
        self.turn.with(at, me, hears(until), |(), at| {
            let end = room.from.checked_add(room.len);
            let end = end.filter(|end| *end <= MemObject::<S>::LONGEST);
            let end = end.ok_or(WriteEnd::TooLarge)?;
            if end > room.most && end > self.len(at) {
                return Err(WriteEnd::TooLarge);
            }
            let pages = (page_of(room.from).0, PageNr(end.div_ceil(PAGE as u64)));
            self.brings_room(at, me, pages)?;
            self.has.with(at, |has, _| {
                let len = self.len_in(has);
                if end > len && room.end == Grows::Yes {
                    if !wrong!(RoomShowsTheOldRest) {
                        has.clears(len, end)
                    }
                    self.ends_at(has, end)
                }
            });
            then(at);
            Ok(())
        })?
    }
    /// A page for each place from `from` to `to`, with the turn. First it takes the room for all of them, and if there isn't so much, nothing has changed.
    ///
    /// A frame may still be lacking then, or a kill come in between. What is there by then stays, as room that the file has.
    fn brings_room(
        &self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        (from, to): (PageNr, PageNr),
    ) -> Result<(), WriteEnd> {
        let wanted = to.0.saturating_sub(from.0);
        let has = self.has.with(at, |has, _| has.takes.has.pages.0 as u64);
        // So that nobody looks at more blocks than all files can have.
        if wanted.saturating_sub(has) > TreeRoom::<S>::of_all().0 as u64 {
            return Err(WriteEnd::NoRoom);
        }
        let mut lacks = Places::NONE;
        for (from, to) in blocks(from, to) {
            lacks.more(self.has.with(at, |has, _| has.lack(from, to)));
            S::pauses(&mut at.lend())
        }
        // Nobody but whoever has the file mapped brings another page meanwhile, and nobody takes one away. So it's enough.
        let Some(mut room) = self.room.many(lacks) else {
            if wrong!(ARefusalKeepsSomeRoom)
                && let Some(mut one) = self.room.one(Lacks::AListToo)
            {
                self.brings_one(at, from, &mut one)?
            }
            return Err(WriteEnd::NoRoom);
        };
        for (from, to) in blocks(from, to) {
            let pages = index(to.0 - from.0);
            for nr in (0..pages).map(|nth| from.behind(Pages(nth))) {
                self.brings_one(at, nr, &mut room)?
            }
            me.word().alive()?;
            S::pauses(&mut at.lend())
        }
        Ok(())
    }
    fn brings_one(
        &self,
        at: &mut At<'_, SizeL>,
        nr: PageNr,
        room: &mut NewRoom<'_, S>,
    ) -> Result<(), WriteEnd> {
        let look = |has: &mut Has<S>, _: &mut At<'_, PagesL>| (has.frame(nr), has.lacks(nr));
        let (there, lacks) = self.has.with(at, look);
        if there.is_some() {
            return Ok(());
        }
        let mut page = Some(S::memory().frames.take(at)?);
        let mut list = match lacks {
            Lacks::APage => None,
            Lacks::AListToo => Some(NewBlock::take(at, Need::CanDoWithout)?),
        };
        self.has.with(at, |has, _| {
            if has.frame(nr).is_none() {
                let page = must(page.take(), "it's there");
                has.brings(nr, page, &mut list, room, PageSlot::kept)
            }
        });
        Ok(())
    }
    /// Whether the page is there, in front of the end.
    pub(crate) fn has_page<H: Level>(&self, at: &mut At<'_, H>, nr: PageNr) -> bool {
        self.has
            .with(at, |has, _| nr < self.pages(has) && has.frame(nr).is_some())
    }
    /// The pages from `first` on, portion by portion. Nobody finds them any more.
    #[inline(never)]
    fn lets_all_go<H: MayAllocate>(&self, at: &mut At<'_, H>, first: PageNr) {
        let mut gone = Gone {
            list: None,
            some: [const { PageSlot::empty() }; IN_ONE_HOLD],
            room: Places::NONE,
        };
        while !wrong!(ACutKeepsItsPages)
            && self.has.with(at, |has, _| has.lets_go(first, &mut gone)) > Pages(0)
        {
            gone.go(&self.room);
            if wrong!(ACutIsOneHold) {
                break;
            }
            S::pauses(&mut at.lend())
        }
    }
    /// See [`MemObject::cut`].
    ///
    /// Bare: a file's length in bytes.
    fn cut<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: u64,
        until: Until,
        look: impl FnOnce(&mut At<'_, PagesL>, Cut) -> Result<(), R>,
        then: impl FnOnce(&mut At<'_, SizeL>),
    ) -> Result<(), CutEnd<R>> {
        if to > MemObject::<S>::LONGEST {
            return Err(CutEnd::TooLarge);
        }
        let cut = self.turn.with(at, me, hears(until), |(), at| {
            let (last, within) = page_of(to);
            let first = PageNr(last.0 + u64::from(within > 0));
            let mapped = self.has.with(at, |has, at| {
                let from = self.len_in(has);
                let mapped = self.maps();
                look(at, Cut { from, to, mapped })?;
                self.ends_at(has, to);
                // Shorter: what was behind the new end. Longer: what a mapping has left behind the old one.
                has.clears(from.min(to), from.max(to));
                Ok::<_, R>(if to < from { mapped } else { Maps::Nobody })
            })?;
            then(at);
            // From here on nobody finds these, and nobody makes the file longer before they have gone.
            if mapped == Maps::Somebody && !wrong!(ACutVisitsNobody) {
                self.leaves_all_memories(at, me, first)
            }
            if !wrong!(ACutEndsItsTurnFirst) {
                self.lets_all_go(at, first)
            }
            Ok(())
        });
        if wrong!(ACutEndsItsTurnFirst) {
            self.lets_all_go(at, page_of(to).0)
        }
        match cut {
            Ok(done) => done.map_err(CutEnd::Refused),
            Err(why) => Err(CutEnd::Ended(why)),
        }
    }
}

/// The turn of somebody who writes to a file. Nobody else writes to it or cuts it meanwhile.
pub struct WriteTurn<'a, S: Sys> {
    data: &'a Data<S>,
    /// Bare: a place in the file, where it ended by then. Planted mistake `TheEndIsFoundBeforeTheTurn`.
    early: Option<u64>,
}
impl<S: Sys> WriteTurn<'_, S> {
    /// As [`MemObject::write`]. `begins` comes before the first byte, if there is something to write and a place for it. Also if nothing gets in then: so a
    /// tree sets a file's times there, as Linux does.
    ///
    /// Bare: a place in the file that is the longest that it may be, and a count of bytes.
    pub fn writes(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        to: (WriteAt, u64, usize),
        begins: &mut dyn FnMut(&mut At<'_, StreamL>),
        from: &mut NextBytes<'_, S>,
    ) -> Result<Written, WriteEnd> {
        self.data.write(at, me, to, self.early, begins, from)
    }
}

/// A file in the machine's memory.
impl<S: Sys> MemObject<S> {
    /// No file is longer: a place in one is a number with a sign, for the programs.
    pub const LONGEST: u64 = i64::MAX as u64;
    /// An empty one, in a tree that has so much `room`. Its pages count `for_whom`, each once, until they go.
    pub fn of_bytes<H: MayAllocate>(
        at: &mut At<'_, H>,
        room: Ref<TreeRoom<S>>,
        for_whom: Option<&Ref<Tally<S>>>,
    ) -> Result<Ref<MemObject<S>>, TakeError> {
        MemObject::new(at, Back::File(Data::new(room, for_whom)))
    }
    fn data(&self) -> &Data<S> {
        let Back::File(data) = &self.back else {
            stop("only a file in memory is read, written and cut like this")
        };
        data
    }
    /// How long it is now.
    ///
    /// Bare: a file's length in bytes.
    pub fn len<H: Level>(&self, at: &mut At<'_, H>) -> u64 {
        self.data().len(at)
    }
    /// The same without a lock, for whoever only looks and has one behind which a file's mayn't come, such as a tree's. Where a write at the end
    /// begins and where a read stops come from the file's own hold.
    ///
    /// Bare: a file's length in bytes.
    pub fn length_at_a_glance(&self) -> u64 {
        // Acquire: who hears of a length finds the bytes in front of it.
        self.data().len.load(Acquire)
    }
    /// So many pages it has.
    pub fn pages<H: Level>(&self, at: &mut At<'_, H>) -> Pages {
        self.data().has.with(at, |has, _| has.takes.has.pages)
    }
    /// Gives the bytes behind `from` to `to`, as many as are wanted or there are, and says how many. It takes no turn.
    ///
    /// If `to` takes no more, whoever calls knows how much it had taken. A kill ends it between two pages, as it does a [write](MemObject::write).
    ///
    /// Bare: a place in the file, and counts of bytes.
    pub fn read(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        from: u64,
        wanted: usize,
        to: &mut NextPiece<'_, S>,
    ) -> Result<usize, AccessError> {
        self.data().read(at, me, from, wanted, to)
    }
    /// Where the next bytes are from there on, or the next hole. `None` from the end on, and where no more bytes come. It takes no turn, so what it finds may be
    /// old as soon as it says so.
    ///
    /// It looks at one block in each hold. A kill ends it, and then the answer means nothing.
    ///
    /// Bare: places in the file.
    pub fn finds(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        from: u64,
        sought: Sought,
    ) -> Option<u64> {
        self.data().finds(at, me, from, sought)
    }
    /// Keeps room, in one turn: each page there is the file's from now on. Where nobody has written yet it's zeros, and a [hole](Sought::AHole). `then`
    /// comes right after that, still in the turn.
    ///
    /// If the tree or the machine hasn't got room for all of it, nothing has changed.
    pub fn keeps_room(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        room: KeptRoom,
        until: Until,
        then: impl FnOnce(&mut At<'_, SizeL>),
    ) -> Result<(), WriteEnd> {
        self.data().keeps_room(at, me, room, until, then)
    }
    /// Writes `len` bytes that come `from` somebody, in one turn. No byte goes behind `most`.
    ///
    /// It says how many are in. That is less only if something came in the way or `from` has no more, and an error only if nothing is in. A kill ends it between two
    /// pages.
    ///
    /// Bare: a place in the file that is the longest that it may be, and a count of bytes.
    pub fn write(
        &self,
        at: &mut At<'_, PositionL>,
        me: &Current<'_, S>,
        (to, most, len): (WriteAt, u64, usize),
        until: Until,
        from: &mut NextBytes<'_, S>,
    ) -> Result<Written, WriteEnd> {
        self.turn(at, me, until, |turn, at| {
            turn.writes(&mut at.lend(), me, (to, most, len), &mut |_| (), from)
        })?
    }
    /// The file's turn, for one write or several. Whoever takes the bytes out of something that has a turn of its own takes that in here.
    pub fn turn<R, H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
        f: impl FnOnce(&WriteTurn<'_, S>, &mut At<'_, SizeL>) -> R,
    ) -> Result<R, Ended> {
        self.data().write_turn(at, me, until, f)
    }
    /// Whether a program has a part of it mapped. It asks no lock. So a mapping that has just gone may still count, and one that was there before
    /// this began is never missed. Only a look at a [`cut`](MemObject::cut) knows that none comes before the change.
    pub fn is_mapped(&self) -> Maps {
        self.data().maps()
    }
    /// When a program last touched a page to write there through a mapping, by the counter: [`Sys::wall_at`]. 0 if nobody has. It asks no lock.
    ///
    /// More writes to the same page, and one to a page that the mapping has read before, go by unseen.
    pub fn last_touch(&self) -> Ticks {
        self.data().touched.get()
    }
    /// Makes it so long, shorter or longer. What is new is zeros.
    ///
    /// `look` is asked in the hold that changes the length, and may refuse. `then` comes right after that hold, still in the file's turn. A kill ends only the wait for the file's turn. Once the length has
    /// changed the cut has happened, and the pages behind the end have to go, whoever is killed. It gives way between two blocks of them.
    ///
    /// Bare: a file's length in bytes.
    pub fn cut<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: u64,
        until: Until,
        look: impl FnOnce(&mut At<'_, PagesL>, Cut) -> Result<(), R>,
        then: impl FnOnce(&mut At<'_, SizeL>),
    ) -> Result<(), CutEnd<R>> {
        self.data().cut(at, me, to, until, look, then)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU64;

    /// The later of two touches stays, whichever is heard first.
    #[test]
    fn the_latest_touch_stays() {
        for both in [[3, 5], [5, 3]] {
            let latest = Latest(AtomicU64::new(0));
            for now in both {
                latest.hears(Ticks(now))
            }
            assert_eq!(latest.get(), Ticks(5), "the later one of the two")
        }
    }
}
