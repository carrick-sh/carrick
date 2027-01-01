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
    tally::takes_one,
};
use carrick_arch::{Frame, PAGE, Pages};
use carrick_sync::{
    At, AtomU64, Current, Drain, Ended, Killed, Law, Level, Locked, MayAllocate, Mutex, PagesL,
    SizeL, Top, Until,
};
use carrick_wire::{Racy, check, index, must, stop, wrong};
use core::{
    mem,
    ops::Range,
    sync::atomic::Ordering::{Acquire, Relaxed, Release},
};

/// How much room a tree of files has, and how much of it is taken. Each page of its files takes one place, from the moment before it gets
/// its frame until it goes. What a file needs beside its pages takes none.
///
/// **All files in memory together take at most seven eighths of the machine's memory,** also if their trees have no limit. So there is always some
/// left to run a program that removes one.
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
    /// One more page, if there is room in the tree and in the machine. Two CPUs never get the last one both.
    fn one(&self) -> Option<OnePage<'_, S>> {
        let most = self.most.unwrap_or(Pages(usize::MAX));
        if !takes_one::<S>(&self.taken, most.0) {
            return None;
        }
        let all = &S::memory().in_files;
        if wrong!(EachTreeHasAllForItself) && self.taken() <= TreeRoom::<S>::of_all() {
            all.add(1, Relaxed);
        } else if !takes_one::<S>(all, TreeRoom::<S>::of_all().0) {
            self.taken.sub(1, Relaxed);
            return None;
        }
        Some(OnePage(Some(self)))
    }
    /// Whether there is room for one more just now.
    fn has_any(&self) -> bool {
        let all = S::memory().in_files.load(Relaxed);
        self.most.is_none_or(|most| self.taken() < most)
            && Pages(index(all)) < TreeRoom::<S>::of_all()
    }
    fn gives(&self, pages: Pages) {
        if wrong!(APageKeepsItsRoom) {
            return;
        }
        self.taken.sub(pages.0 as u64, Relaxed);
        S::memory().in_files.sub(pages.0 as u64, Relaxed);
    }
}
/// Room for a page that isn't in a file yet. It goes back, unless the file [keeps](Has::brings) it.
struct OnePage<'a, S: Sys>(Option<&'a TreeRoom<S>>);
impl<S: Sys> Drop for OnePage<'_, S> {
    fn drop(&mut self) {
        if let Some(room) = self.0 {
            room.gives(Pages(1))
        }
    }
}
/// The room that a file's pages take. It goes back with the file.
struct Takes<S: Sys> {
    room: Ref<TreeRoom<S>>,
    pages: Pages,
}
impl<S: Sys> Takes<S> {
    fn more(&mut self, mut one: OnePage<'_, S>) {
        one.0 = None;
        self.pages.0 = self.pages.0.saturating_add(1)
    }
    /// The pages have left the file, and still have their frames. So their room stays taken until [those go](Gone::go).
    fn fewer(&mut self, gone: Pages) {
        let left = self.pages.0.checked_sub(gone.0);
        self.pages.0 = must(left, "a page goes that took no room");
        if wrong!(RoomGoesBeforeItsPages) {
            self.room.gives(gone)
        }
    }
}
impl<S: Sys> Drop for Takes<S> {
    fn drop(&mut self) {
        self.room.gives(self.pages)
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
pub type NextBytes<'a, S> = dyn FnMut(&mut At<'_, SizeL>, &Current<'_, S>, &Racy<'_>) -> (usize, Result<(), AccessError>)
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
    dyn FnMut(&mut At<'_, Top>, &Current<'_, S>, Piece<'_>) -> Result<(), AccessError> + 'a;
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
/// So many pages go in one hold of the lock.
const IN_ONE_HOLD: usize = 64;
/// After so many pages a long read or write gives way once.
const IN_ONE_STRETCH: usize = 64;

pub(crate) struct Data<S: Sys> {
    pub(crate) nr: Nr,
    /// Whoever writes or cuts.
    turn: Mutex<(), SizeL, S>,
    has: Locked<Has<S>, PagesL, S>,
    /// So many mappings show it, or parts of one. The first one comes under the lock of `has`, so a look at a cut knows of it. Whoever makes
    /// another out of one that is there needs no lock, and whoever lets go of one has flushed before.
    mapped: S::U64,
    room: Ref<TreeRoom<S>>,
}
struct Has<S: Sys> {
    /// Bare: a file's length in bytes.
    len: u64,
    all: Map<BlockNr, List<S>, S>,
    /// The pages and their lists, for the container whose program has made the file.
    held: Option<Held<S>>,
    takes: Takes<S>,
}
impl<S: Sys> Law for Has<S> {
    /// Nobody waits for a page or a length.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// A page for a place where none is, and its room.
struct NewPage<'a, S: Sys> {
    room: OnePage<'a, S>,
    page: Counted<S>,
}
enum Lacks {
    APage,
    AListToo,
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
    /// Of `list` it takes what the file still lacks.
    fn brings(
        &mut self,
        nr: PageNr,
        NewPage { room, page }: NewPage<'_, S>,
        list: &mut Option<NewBlock<S>>,
    ) {
        let (block, place) = BlockNr::of_page(nr);
        let mut frames = Pages(1);
        if matches!(self.lacks(nr), Lacks::AListToo) {
            let NewBlock(room, list) = must(list.take(), "whoever brings a page has looked");
            let old = self.all.insert(room, block, list);
            check(old.is_none(), "PAGE: a block takes the place of another");
            frames.0 += 1
        }
        if let Some(held) = self
            .held
            .as_mut()
            .filter(|_| !wrong!(AFilesPageIsntCounted))
        {
            held.more(frames)
        }
        let slots = self.all.get_mut(&block).and_then(List::slots_mut);
        let slot = must(
            slots.and_then(|slots| slots.get_mut(place)),
            "a block has a place for it",
        );
        self.takes.more(room);
        check(
            slot.frame().is_none(),
            "PAGE: a file has two pages for one place",
        );
        *slot = PageSlot::new(PageRef::Everybodys(page))
    }
    /// So many pages are in front of the end.
    fn pages(&self) -> PageNr {
        PageNr(self.len.div_ceil(PAGE as u64))
    }
    /// The bytes from `start` to `end` are in. If the file ended before those, what is between is zeros.
    ///
    /// Bare: places in the file.
    fn grows(&mut self, start: u64, end: u64) {
        if start > self.len {
            self.clears(self.len, start)
        }
        self.len = self.len.max(end)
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
    fn gives_up(&mut self, nr: PageNr) -> Option<(PageSlot<S>, Option<List<S>>)> {
        let (block, place) = BlockNr::of_page(nr);
        let list = self.all.get_mut(&block)?;
        let slot = mem::replace(list.slots_mut()?.get_mut(place)?, PageSlot::empty());
        slot.frame()?;
        let list = if list.is_empty() {
            self.all.remove(&block)
        } else {
            None
        };
        self.fewer(Pages(1), Pages(1 + usize::from(list.is_some())));
        Some((slot, list))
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
                self.fewer(some, some);
                gone.room = some;
                return some;
            }
        }
        let Some((nr, _)) = self.all.starting_at(&whole) else {
            return Pages(0);
        };
        let nr = *nr;
        let list = must(self.all.remove(&nr), "it was there just now");
        let pages = list.slots().iter().inspect(|_| S::step());
        let pages = Pages(pages.filter(|page| page.frame().is_some()).count());
        let frames = Pages(pages.0 + 1);
        self.fewer(pages, frames);
        gone.room = pages;
        gone.list = Some(list);
        frames
    }
    fn fewer(&mut self, pages: Pages, frames: Pages) {
        self.takes.fewer(pages);
        if let Some(held) = self
            .held
            .as_mut()
            .filter(|_| !wrong!(AFilesPageIsntCounted))
        {
            held.fewer(frames)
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
    room: Pages,
}
impl<S: Sys> Gone<S> {
    /// First the frames are on their way back, and then their room is free. Whoever takes that room and finds no frame waits for those, and hears
    /// of no lack of memory. They are free at this CPU's next drain point, so for a moment files may have a little more than their share.
    fn go(&mut self, room: &TreeRoom<S>) {
        self.list = None;
        for page in &mut self.some {
            *page = PageSlot::empty()
        }
        let took = mem::replace(&mut self.room, Pages(0));
        if !wrong!(RoomGoesBeforeItsPages) {
            room.gives(took)
        }
    }
}

impl<S: Sys> Data<S> {
    pub(crate) fn new(room: Ref<TreeRoom<S>>, for_whom: Option<&Ref<Tally<S>>>) -> Data<S> {
        let has = Has {
            len: 0,
            all: Map::new(),
            held: for_whom.map(|tally| Held::nothing(tally.clone())),
            takes: Takes {
                room: room.clone(),
                pages: Pages(0),
            },
        };
        Data {
            nr: Nr::new::<S>(),
            turn: Mutex::new(()),
            has: Locked::new(has),
            mapped: S::U64::new(0),
            room,
        }
    }
    /// Bare: a file's length in bytes.
    fn len<H: Level>(&self, at: &mut At<'_, H>) -> u64 {
        self.has.with(at, |has, _| has.len)
    }
    /// See [`MemObject::read`].
    ///
    /// Bare: a place in the file, and counts of bytes.
    fn read(
        &self,
        at: &mut At<'_, Top>,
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
            let (len, page) = self.has.with(at, |has, _| (has.len, has.page(nr)));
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
    /// See [`MemObject::write`].
    ///
    /// Bare: a place in the file that is the longest that it may be, and a count of bytes.
    fn write(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        (to, most, len): (WriteAt, u64, usize),
        until: Until,
        from: &mut NextBytes<'_, S>,
    ) -> Result<Written, WriteEnd> {
        let early = wrong!(TheEndIsFoundBeforeTheTurn).then(|| self.len(at));
        self.turn.with(at, me, until, |(), at| {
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
            let (mut count, mut pages) = (0, 0);
            while count < len {
                let place = begin + count as u64;
                let (nr, start) = page_of(place);
                let some = (len - count).min(PAGE - start);
                let (copied, end) = self.writes(at, me, nr, start..start + some, from);
                count += copied;
                if let Err(why) = end {
                    if count == 0 {
                        return Err(why);
                    }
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
            Ok(Written {
                end: begin + count as u64,
                count,
            })
        })?
    }
    /// One page's part of a write, with the turn. Says how much is in, and why no more. Whatever is in belongs to the file already.
    ///
    /// The page comes first, and the bytes go right into it. So they are copied once, also if a program touches the same page meanwhile. Behind
    /// the end nobody finds it before the length says so.
    ///
    /// Bare: a place in the page, and a count of bytes.
    fn writes(
        &self,
        at: &mut At<'_, SizeL>,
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
            self.has
                .with(at, |has, _| has.grows(start, start + within.len() as u64))
        }
        let bytes = page.bytes().part(within.start, within.len());
        let (copied, end) = from(at, me, &must(bytes, "it's inside of the page"));
        drop(page);
        let gone = self.has.with(at, |has, _| {
            if copied > 0 {
                has.grows(start, start + copied as u64);
                return None;
            }
            // Of a page with nothing in it nobody hears, and the hole stays one. But in front of the end a program that maps the file may have it by now.
            // Whoever maps it later finds the hole.
            let has_it = nr < has.pages() && self.maps() == Maps::Somebody;
            let goes = came == Came::Now && !has_it && !wrong!(AWriteOfNothingLeavesAPage);
            goes.then(|| has.gives_up(nr)).flatten()
        });
        if gone.is_some() {
            drop(gone);
            self.room.gives(Pages(1))
        }
        (copied, end.map_err(WriteEnd::Memory))
    }
    /// The page there, and if there is none, one of zeros comes.
    fn page_for_a_write(
        &self,
        at: &mut At<'_, SizeL>,
        nr: PageNr,
    ) -> Result<(Counted<S>, Came), WriteEnd> {
        let (there, lacks) = self.has.with(at, |has, _| (has.page(nr), has.lacks(nr)));
        if let Some(page) = there? {
            return Ok((page, Came::Before));
        }
        let room = self.room.one().ok_or(WriteEnd::NoRoom)?;
        let page = S::memory().frames.take(at)?;
        let mut list = match lacks {
            Lacks::APage => None,
            Lacks::AListToo => Some(NewBlock::take(at, Need::CanDoWithout)?),
        };
        let mut new = Some(NewPage { room, page });
        // Whoever has touched the file meanwhile may have brought one, or its list. Then this takes that, and its own go back after the hold.
        self.has.with(at, |has, _| {
            if let Some(page) = has.page(nr)? {
                return Ok((page, Came::Before));
            }
            has.brings(nr, must(new.take(), "it's there"), &mut list);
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
        brings: Brings<'_, S>,
    ) -> Result<(Frame, Came), NoFilePage> {
        self.has.with(at, |has, _| {
            if nr >= has.pages() && !wrong!(ATouchDoesntAskForTheEnd) {
                return Err(NoFilePage::PastTheEnd);
            }
            if let Some(frame) = has.frame(nr) {
                return Ok((frame, Came::Before));
            }
            if !self.room.has_any() {
                return Err(NoFilePage::NoRoom);
            }
            let page = brings.pages.left() == Pages(0);
            let block = matches!(has.lacks(nr), Lacks::AListToo);
            if page || block && brings.block.is_none() {
                return Err(NoFilePage::Lacks { page, block });
            }
            let new = NewPage {
                room: self.room.one().ok_or(NoFilePage::NoRoom)?,
                page: must(brings.pages.next(), "it's there"),
            };
            has.brings(nr, new, brings.block);
            Ok((must(has.frame(nr), "it has just come"), Came::Now))
        })
    }
    /// Which pages from `first` on are there, one for each place.
    pub(crate) fn those_there<H: Level>(
        &self,
        at: &mut At<'_, H>,
        first: PageNr,
        frames: &mut [Option<Frame>],
    ) {
        self.has.with(at, |has, _| {
            let left = has.pages().0.saturating_sub(first.0);
            let left = usize::try_from(left).unwrap_or(usize::MAX);
            // Side by side in a file may be in two of its blocks.
            let mut done = 0;
            while let Some(rest) = frames.get_mut(done..).filter(|rest| !rest.is_empty()) {
                let (block, place) = BlockNr::of_page(first.behind(Pages(done)));
                let many = rest.len().min(SLOTS - place);
                let slots = has.all.get(&block);
                let slots = slots.and_then(|list| list.slots().get(place..));
                let slots = slots.unwrap_or_default().iter().take(many);
                let places = rest.iter_mut().take(left.saturating_sub(done));
                for (frame, slot) in places.zip(slots) {
                    S::step();
                    *frame = slot.frame()
                }
                done += many
            }
        })
    }
    /// Whether the page is there, in front of the end.
    pub(crate) fn has_page<H: Level>(&self, at: &mut At<'_, H>, nr: PageNr) -> bool {
        self.has
            .with(at, |has, _| nr < has.pages() && has.frame(nr).is_some())
    }
    /// See [`MemObject::cut`].
    ///
    /// Bare: a file's length in bytes.
    fn cut<R>(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        to: u64,
        until: Until,
        look: impl FnOnce(&mut At<'_, PagesL>, Cut) -> Result<(), R>,
    ) -> Result<(), CutEnd<R>> {
        if to > MemObject::<S>::LONGEST {
            return Err(CutEnd::TooLarge);
        }
        let cut = self.turn.with(at, me, until, |(), at| {
            let (last, within) = page_of(to);
            let first = PageNr(last.0 + u64::from(within > 0));
            let mapped = self.has.with(at, |has, at| {
                let from = has.len;
                let mapped = self.maps();
                look(at, Cut { from, to, mapped })?;
                has.len = to;
                // Shorter: what was behind the new end. Longer: what a mapping has left behind the old one.
                has.clears(from.min(to), from.max(to));
                Ok::<_, R>(if to < from { mapped } else { Maps::Nobody })
            })?;
            // From here on nobody finds these, and nobody makes the file longer before they have gone.
            if mapped == Maps::Somebody && !wrong!(ACutVisitsNobody) {
                self.leaves_all_memories(at, me, first)
            }
            let mut gone = Gone {
                list: None,
                some: [const { PageSlot::empty() }; IN_ONE_HOLD],
                room: Pages(0),
            };
            while !wrong!(ACutKeepsItsPages)
                && self.has.with(at, |has, _| has.lets_go(first, &mut gone)) > Pages(0)
            {
                gone.go(&self.room);
                S::pauses(&mut at.lend())
            }
            Ok(())
        });
        match cut {
            Ok(done) => done.map_err(CutEnd::Refused),
            Err(why) => Err(CutEnd::Ended(why)),
        }
    }
}

/// A file in the machine's memory.
impl<S: Sys> MemObject<S> {
    /// No file is longer: a place in one is a number with a sign, for the programs.
    pub const LONGEST: u64 = i64::MAX as u64;
    /// An empty one, in a tree that has so much `room`. Its pages count `for_whom`, each once, until they go.
    ///
    /// Nobody can have a private mapping of it yet: a cut doesn't know how to take the copies away.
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
    /// So many pages it has.
    pub fn pages<H: Level>(&self, at: &mut At<'_, H>) -> Pages {
        self.data().has.with(at, |has, _| has.takes.pages)
    }
    /// Gives the bytes behind `from` to `to`, as many as are wanted or there are, and says how many. It takes no turn.
    ///
    /// If `to` takes no more, whoever calls knows how much it had taken. A kill ends it between two pages, as it does a [write](MemObject::write).
    ///
    /// Bare: a place in the file, and counts of bytes.
    pub fn read(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        from: u64,
        wanted: usize,
        to: &mut NextPiece<'_, S>,
    ) -> Result<usize, AccessError> {
        self.data().read(at, me, from, wanted, to)
    }
    /// Writes `len` bytes that come `from` somebody, in one turn. No byte goes behind `most`.
    ///
    /// It says how many are in. That is less only if something came in the way, and an error only if nothing is in. A kill ends it between two
    /// pages.
    ///
    /// Bare: a place in the file that is the longest that it may be, and a count of bytes.
    pub fn write(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        (to, most, len): (WriteAt, u64, usize),
        until: Until,
        from: &mut NextBytes<'_, S>,
    ) -> Result<Written, WriteEnd> {
        self.data().write(at, me, (to, most, len), until, from)
    }
    /// Whether a program has a part of it mapped. It asks no lock. So a mapping that has just gone may still count, and one that was there before
    /// this began is never missed. Only a look at a [`cut`](MemObject::cut) knows that none comes before the change.
    pub fn is_mapped(&self) -> Maps {
        self.data().maps()
    }
    /// Makes it so long, shorter or longer. What is new is zeros.
    ///
    /// `look` is asked in the hold that changes the length, and may refuse. A kill ends only the wait for the file's turn. Once the length has
    /// changed the cut has happened, and the pages behind the end have to go, whoever is killed. It gives way between two blocks of them.
    ///
    /// Bare: a file's length in bytes.
    pub fn cut<R>(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        to: u64,
        until: Until,
        look: impl FnOnce(&mut At<'_, PagesL>, Cut) -> Result<(), R>,
    ) -> Result<(), CutEnd<R>> {
        self.data().cut(at, me, to, until, look)
    }
}
