//! Address spaces, and the objects they map.
use crate::{
    About, Counted, Map, NoMemory, PageRef, Pooled, Ref, Sys, Vacant,
    frames::PageSlot,
    tables::{Missing, Shootdown, Spare, Tables},
};
use carrick_arch::{Access, Arch, Frame, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_sync::{
    At, Current, Drain, FrontL, Gate, Killed, Law, LayoutL, Level, Locked, MaySleep,
    MayWaitForever, PagesL, RwMutex, State, TablesL, Top,
};
use carrick_wire::{Count, Racy, check, index, must, wrong};
use core::{
    iter,
    marker::PhantomData,
    mem,
    ptr::{from_ref, null},
};

pub struct Space<S: Sys> {
    layout: RwMutex<Layout<S>, LayoutL, S>,
    /// The root of `tables`, which never changes. A CPU that switches to it needs no lock. It goes before them,
    /// because they have to live as long as it does.
    root: <S::A as Arch>::Root,
    tables: Locked<Tables<S>, TablesL, S>,
}
/// What is mapped where. No two overlap.
struct Layout<S: Sys> {
    mappings: Map<UserVa, Mapping<S>, S, Gaps>,
    heap: Option<Heap>,
}
/// Where a program's heap begins and ends. That is two numbers, and no mapping: a program may take a page out of its heap, or
/// map something else there, and the end stays where it is.
#[derive(Clone, Copy)]
struct Heap {
    start: UserVa,
    end: UserVa,
}
type Room<S> = Vacant<UserVa, Mapping<S>, S, Gaps>;
struct Mapping<S: Sys> {
    pages: Pages,
    /// `None` if nothing may be done there. So it is if there are no pages.
    rights: Option<Rights>,
    promise: Promise,
    holds: Holds<S>,
}
enum Holds<S: Sys> {
    /// Addresses only.
    Nothing,
    /// All but the `first` so many of these. Those are another mapping's, or gone, and so are any that are left
    /// at the end.
    Private { front: Ref<Front<S>>, first: Pages },
}
impl<S: Sys> Holds<S> {
    /// Pages of its own, which nobody has touched.
    fn zeros<H: MaySleep>(at: &mut At<'_, H>) -> Result<Holds<S>, NoMemory> {
        Ok(Holds::Private {
            front: Front::new(at)?,
            first: Pages(0),
        })
    }
}
impl<S: Sys> Mapping<S> {
    /// A part of it, behind so many `others`. The pages stay in the one set that both share.
    fn part(&self, others: Pages, pages: Pages) -> Mapping<S> {
        let holds = match &self.holds {
            Holds::Nothing => Holds::Nothing,
            Holds::Private { front, first } => Holds::Private {
                front: front.clone(),
                first: if wrong!(BothPartsBeginAtTheFirst) {
                    *first
                } else {
                    Pages(first.0 + others.0)
                },
            },
        };
        Mapping {
            pages,
            rights: self.rights,
            promise: self.promise,
            holds,
        }
    }
    /// Whether so many of its pages may get these rights.
    fn may_get(&self, to: Option<Rights>, pages: Pages) -> Result<(), MapError> {
        let writes = |rights: Option<Rights>| rights.is_some_and(|rights| rights.write);
        match self.holds {
            // One without pages has none that anybody could have a right to.
            Holds::Nothing if to.is_some() => Err(MapError::Refused),
            Holds::Private { .. } if writes(to) && !writes(self.rights) => {
                self.promise.can_be_kept::<S>(pages)
            }
            Holds::Nothing | Holds::Private { .. } => Ok(()),
        }
    }
}
fn may(rights: Rights, access: Access) -> bool {
    match access {
        Access::Read => true,
        Access::Write => rights.write,
        Access::Execute => rights.execute,
    }
}

/// Where a part of the list begins and ends, and the most bytes in it that nobody has side by side. What is
/// below [`UserVa::LOWEST`] counts as taken.
///
/// They are numbers, because a mapping may end where the user half does, and no [`UserVa`] is there.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Gaps {
    /// Bare: an address that may be just behind the user half.
    start: u64,
    /// Bare: an address that may be just behind the user half.
    end: u64,
    /// Bare: a count of bytes.
    widest: u64,
}
impl<S: Sys> About<UserVa, Mapping<S>> for Gaps {
    fn new(at: &UserVa, mapping: &Mapping<S>, left: Option<&Gaps>, right: Option<&Gaps>) -> Gaps {
        let start = at.get().max(UserVa::LOWEST.get());
        let end = end_of(*at, mapping.pages).max(start);
        let before = left.map_or(0, |left| left.widest.max(start - left.end));
        let after = right.map_or(0, |right| right.widest.max(right.start - end));
        Gaps {
            start: left.map_or(start, |left| left.start),
            end: right.map_or(end, |right| right.end),
            widest: before.max(after),
        }
    }
}
/// The first address behind them, which may be the end of the user half.
///
/// Bare: an address that may be just behind the user half.
fn end_of(at: UserVa, pages: Pages) -> u64 {
    at.get() + (pages.0 * PAGE) as u64
}

/// What a program may do with its heap.
const HEAP: Rights = Rights {
    write: true,
    execute: false,
};
/// So many entries change in one hold of the lock on the page tables.
pub(crate) const AT_ONCE: usize = 64;

/// `None` if they aren't whole pages in the user half, or none at all.
fn whole(start: UserVa, pages: Pages) -> Option<VaRange> {
    let len = pages.0.checked_mul(PAGE)? as u64;
    let end = start.get().checked_add(len)?;
    let fits = start.get().is_multiple_of(PAGE as u64) && len > 0 && end <= UserVa::END;
    fits.then_some(VaRange { start, pages })
}
/// Page number `n` of a range that has it.
///
/// Bare: how many pages of the range come before it.
pub(crate) fn page_of(range: VaRange, n: usize) -> UserVa {
    let va = UserVa::new(range.start.get() + (n * PAGE) as u64);
    must(va, "a range is in the user half")
}
/// Some of a mapping's pages, and where they are in its set.
#[derive(Clone, Copy)]
struct Part {
    range: VaRange,
    first: Nth,
}
impl Part {
    /// What is behind so many pages, if anything is.
    fn behind(self, Pages(n): Pages) -> Option<Part> {
        let left = self.range.pages.0.checked_sub(n).filter(|left| *left > 0)?;
        Some(Part {
            range: VaRange {
                start: page_of(self.range, n),
                pages: Pages(left),
            },
            first: Nth(self.first.0 + n),
        })
    }
    /// Each page with its address.
    fn each(self) -> impl Iterator<Item = (UserVa, Nth)> {
        let at = move |n| (page_of(self.range, n), Nth(self.first.0 + n));
        (0..self.range.pages.0).map(at)
    }
}
/// The pages of a mapping in turns, each short enough for one hold of the lock. What lies in a block that nobody has
/// touched is left out, so a mapping costs what is used of it, however long it is.
struct Turns<'f, S: Sys> {
    front: &'f Front<S>,
    left: Option<Part>,
}
impl<'f, S: Sys> Turns<'f, S> {
    /// `None` if the mapping has only addresses.
    fn of(start: UserVa, mapping: &'f Mapping<S>) -> Option<Turns<'f, S>> {
        let Holds::Private { front, first } = &mapping.holds else {
            return None;
        };
        let pages = mapping.pages;
        let left = Some(Part {
            range: VaRange { start, pages },
            first: Nth(first.0),
        });
        Some(Turns { front, left })
    }
    fn next<H: Level>(&mut self, at: &mut At<'_, H>) -> Option<Part> {
        let left = self.left?;
        let slots = &self.front.slots;
        let block = slots.with(at, |slots, _| slots.block_from(left.first.block()))?;
        let untouched = block.first().0.saturating_sub(left.first.0);
        let left = left.behind(Pages(untouched))?;
        let in_block = SLOTS - left.first.place();
        let pages = Pages(left.range.pages.0.min(in_block).min(AT_ONCE));
        self.left = left.behind(pages);
        let range = VaRange {
            pages,
            ..left.range
        };
        Some(Part { range, ..left })
    }
}

/// A fork asks this before each of its turns, so a kill never waits for all of a big one.
fn goes_on<S: Sys>(me: &Current<'_, S>) -> Result<(), Killed> {
    if wrong!(AForkIsDeaf) {
        return Ok(());
    }
    me.word().alive()
}

impl<S: Sys> Layout<S> {
    const fn new() -> Layout<S> {
        Layout {
            mappings: Map::new(),
            heap: None,
        }
    }
    /// All of them, from the lowest on, and where each starts.
    fn each(&self) -> impl Iterator<Item = (UserVa, &Mapping<S>)> {
        let mut next = UserVa::new(0);
        iter::from_fn(move || {
            let (at, mapping) = self.mappings.starting_at(&next?)?;
            next = UserVa::new(end_of(*at, mapping.pages));
            Some((*at, mapping))
        })
    }
    /// The same mappings for another space. It has a set of its own for each of ours, and nothing is in them yet.
    fn like_this(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
    ) -> Result<(Layout<S>, Sets<'_, S>), NoFork> {
        let (mut new, mut sets) = (Layout::new(), Map::new());
        if !wrong!(AChildHasNoHeap) {
            new.heap = self.heap
        }
        for (start, mapping) in self.each() {
            goes_on(me)?;
            let holds = match &mapping.holds {
                Holds::Nothing => Holds::Nothing,
                Holds::Private { front, first } => Holds::Private {
                    front: if wrong!(AnUntouchedSetGoesToBoth) && front.is_untouched(at) {
                        front.clone()
                    } else {
                        Layout::set_like(at, front, &mut sets)?
                    },
                    first: *first,
                },
            };
            let mapping = Mapping { holds, ..*mapping };
            new.mappings.insert(Vacant::new(at)?, start, mapping);
        }
        Ok((new, sets))
    }
    /// All parts of a mapping that was cut get the same one.
    fn set_like<'l>(
        at: &mut At<'_, LayoutL>,
        front: &'l Front<S>,
        sets: &mut Sets<'l, S>,
    ) -> Result<Ref<Front<S>>, NoMemory> {
        let key = from_ref(front);
        if let Some((_, new)) = sets.get(&key).filter(|_| !wrong!(ForkCopiesASetTwice)) {
            return Ok(new.clone());
        }
        let new = Front::new(at)?;
        let mut next = BlockNr(0);
        while let Some(nr) = front.slots.with(at, |slots, _| slots.block_from(next)) {
            let block = NewBlock::take(at)?;
            new.slots.with(at, |slots, _| slots.add(nr, block));
            next = nr.next()
        }
        sets.insert(Vacant::new(at)?, key, (front, new.clone()));
        Ok(new)
    }
    /// The mapping that has this page, and where it starts.
    fn at(&self, va: UserVa) -> Option<(UserVa, &Mapping<S>)> {
        let (at, mapping) = self.mappings.up_to(&va)?;
        (va.get() < end_of(*at, mapping.pages)).then_some((*at, mapping))
    }
    /// Whether the mapping that has the first page of `range` may get these rights, as far as `range` goes.
    fn may_all_get(&self, range: VaRange, to: Option<Rights>) -> Result<(), MapError> {
        let (at, mapping) = self.at(range.start).ok_or(MapError::Refused)?;
        let end = end_of(at, mapping.pages).min(range.end());
        let pages = index((end - range.start.get()) / PAGE as u64);
        mapping.may_get(to, Pages(pages))
    }
    /// The lowest mapping that has a page in `range`.
    fn first_in(&self, range: VaRange) -> Option<(UserVa, &Mapping<S>)> {
        self.at(range.start).or_else(|| {
            let (at, mapping) = self.mappings.starting_at(&range.start)?;
            (at.get() < end_of(range.start, range.pages)).then_some((*at, mapping))
        })
    }
    /// The highest place with nothing in it. Each step goes one entry down.
    fn gap(&self, pages: Pages) -> Option<VaRange> {
        let len = pages.0.checked_mul(PAGE)? as u64;
        // Nobody has anything below `end`, as far as the last of what is above `place`.
        let (mut end, mut place) = (UserVa::END, self.mappings.top());
        while let Some(entry) = place {
            let fits = |start: u64| end.saturating_sub(start) >= len;
            place = match &entry.right {
                Some(right) if fits(right.about.end) || right.about.widest >= len => &entry.right,
                right => {
                    end = right.as_ref().map_or(end, |right| right.about.start);
                    let its_end = end_of(entry.key, entry.value.pages);
                    if end.saturating_sub(its_end) >= len {
                        break;
                    }
                    end = end.min(entry.key.get());
                    &entry.left
                }
            }
        }
        let start = end.checked_sub(len)?;
        let start = UserVa::new(start).filter(|start| *start >= UserVa::LOWEST)?;
        whole(start, pages)
    }
    /// Is it all in one mapping?
    fn all_one(&self, range: VaRange) -> bool {
        self.at(range.start)
            .is_some_and(|(at, m)| end_of(at, m.pages) >= end_of(range.start, range.pages))
    }
    /// So many more pages at `range`, where nothing is. They go on with the mapping that ends there, if that is alike. So one
    /// that grows page by page stays one, however often it does.
    ///
    /// A page's number in its set follows its address, so the others who have the same set never meet these.
    fn grow(
        &mut self,
        at: &mut At<'_, LayoutL>,
        range: VaRange,
        rights: Rights,
    ) -> Result<(), NoMemory> {
        let promise = Promise::Wanted;
        let below = self.mappings.up_to(&range.start);
        let goes_on = below.is_some_and(|(at, mapping)| {
            end_of(*at, mapping.pages) == range.start.get()
                && matches!(mapping.holds, Holds::Private { .. })
                && (mapping.rights, mapping.promise) == (Some(rights), promise)
        });
        let below = below.map(|(at, _)| *at);
        if let Some(below) = below.filter(|_| goes_on && !wrong!(EachPageOfAHeapIsAMapping)) {
            let (room, mut mapping) = must(self.mappings.take(&below), "it was there just now");
            mapping.pages.0 += range.pages.0;
            self.mappings.insert(room, below, mapping);
            return Ok(());
        }
        let mapping = Mapping {
            pages: range.pages,
            rights: Some(rights),
            promise,
            holds: Holds::zeros(at)?,
        };
        self.mappings.insert(Vacant::new(at)?, range.start, mapping);
        Ok(())
    }
    /// Which ends of `range` are inside a mapping. That one is cut there.
    fn cuts(&self, range: VaRange) -> [bool; 2] {
        let inside =
            |va: Option<UserVa>| va.is_some_and(|va| self.at(va).is_some_and(|(at, _)| at != va));
        [
            inside(Some(range.start)),
            inside(UserVa::new(end_of(range.start, range.pages))),
        ]
    }
    /// Takes the lowest mapping out of `range`, or the part of it that lies in there. The rest stays. `rooms`
    /// has what [`cuts`](Layout::cuts) says, and gets the room of what is gone.
    fn take_from(&mut self, range: VaRange, rooms: &mut Rooms<S>) -> Option<(UserVa, Mapping<S>)> {
        let (at, _) = self.first_in(range)?;
        let (room, all) = must(self.mappings.take(&at), "it was there just now");
        rooms.put(room);
        let pages = |from: u64, to: u64| Pages(index(to.saturating_sub(from) / PAGE as u64));
        let end = end_of(at, all.pages);
        let start = at.max(range.start);
        let before = pages(at.get(), start.get());
        let inside = pages(start.get(), end.min(end_of(range.start, range.pages)));
        let after = Pages(all.pages.0 - before.0 - inside.0);
        if before.0 > 0 {
            self.mappings
                .insert(rooms.get(), at, all.part(Pages(0), before));
        }
        if after.0 > 0 && !wrong!(ACutLosesWhatIsBehind) {
            let others = Pages(before.0 + inside.0);
            let part = all.part(others, after);
            let at = page_of(
                VaRange {
                    start: at,
                    pages: all.pages,
                },
                others.0,
            );
            self.mappings.insert(rooms.get(), at, part);
        }
        Some((start, all.part(before, inside)))
    }
}
/// Our sets of pages by their addresses, each with the one that another space gets for it.
type Sets<'l, S> = Map<*const Front<S>, (&'l Front<S>, Ref<Front<S>>), S>;
/// Places in the list, taken before anything in it changes.
struct Rooms<S: Sys>([Option<Room<S>>; 3]);
impl<S: Sys> Rooms<S> {
    /// Bare: a count of pages.
    fn new<H: MaySleep>(at: &mut At<'_, H>, n: usize) -> Result<Rooms<S>, NoMemory> {
        let mut rooms = Rooms([const { None }; 3]);
        for place in rooms.0.iter_mut().take(n) {
            *place = Some(Vacant::new(at)?)
        }
        Ok(rooms)
    }
    fn get(&mut self) -> Room<S> {
        must(
            self.0.iter_mut().find_map(Option::take),
            "a place for each end was taken",
        )
    }
    /// More than three are never needed at once.
    fn put(&mut self, room: Room<S>) {
        if let Some(place) = self.0.iter_mut().find(|place| place.is_none()) {
            *place = Some(room)
        }
    }
}

/// The private pages that one `map` made. If their mapping is cut, all its parts have this one, so that a
/// fork copies each page once.
pub(crate) struct Front<S: Sys> {
    slots: Locked<Slots<S>, FrontL, S>,
}
impl<S: Sys> Pooled for Front<S> {
    /// Its pages go with its fields.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// In blocks, and each comes with the first touch of a page in it. So a program may reserve far more than there is.
struct Slots<S: Sys> {
    blocks: Map<BlockNr, Block<S>, S>,
}
impl<S: Sys> Law for Slots<S> {
    /// Nothing waits for a page here.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// The slots of 2 MiB, in a frame of their own.
struct Block<S: Sys>(Counted<S>);
const SLOTS: usize = PAGE / size_of::<u64>();
/// Which block of a set.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct BlockNr(usize);
impl BlockNr {
    fn first(self) -> Nth {
        Nth(self.0 * SLOTS)
    }
    fn next(self) -> BlockNr {
        BlockNr(self.0 + 1)
    }
}
/// A block without pages, and its place in the list. Both are taken before the lock.
struct NewBlock<S: Sys>(Vacant<BlockNr, Block<S>, S>, Block<S>);
impl<S: Sys> NewBlock<S> {
    fn take<H: MaySleep>(at: &mut At<'_, H>) -> Result<NewBlock<S>, NoMemory> {
        let block = Block(S::memory().frames.take(at)?);
        Ok(NewBlock(Vacant::new(at)?, block))
    }
}
impl<S: Sys> Block<S> {
    fn slots(&self) -> &[PageSlot<S>; SLOTS] {
        // SAFETY: the frame is this block's alone. It began as zeros, which are empty slots, and
        // nobody writes there in another way.
        unsafe { S::A::window(self.0.frame()).cast().as_ref() }
    }
    fn slots_mut(&mut self) -> &mut [PageSlot<S>; SLOTS] {
        // SAFETY: as above.
        unsafe { S::A::window(self.0.frame()).cast().as_mut() }
    }
}
impl<S: Sys> Drop for Block<S> {
    fn drop(&mut self) {
        self.slots_mut().fill_with(PageSlot::empty)
    }
}
impl<S: Sys> Front<S> {
    /// Without any pages.
    fn new<H: MaySleep>(at: &mut At<'_, H>) -> Result<Ref<Front<S>>, NoMemory> {
        let blocks = Map::new();
        let slots = Locked::new(Slots { blocks });
        Ref::new(at, &S::memory().fronts, Front { slots })
    }
    /// Nobody has touched any page of it.
    fn is_untouched(&self, at: &mut At<'_, LayoutL>) -> bool {
        (self.slots).with(at, |slots, _| slots.block_from(BlockNr(0)).is_none())
    }
    /// Its pages are those of `new` too from now on, which has none yet. Nobody may write to any of them any more,
    /// and every CPU knows.
    fn share(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        new: &Front<S>,
    ) -> Result<(), Killed> {
        let mut next = BlockNr(0);
        while let Some(nr) = self.slots.with(at, |slots, _| slots.block_from(next)) {
            for first in (nr.first().0..nr.next().first().0).step_by(AT_ONCE) {
                goes_on(me)?;
                // One after the other, because nobody has the locks of two sets.
                let mut pages = [const { PageSlot::empty() }; AT_ONCE];
                self.slots.with(at, |slots, _| {
                    for (n, page) in (first..).zip(&mut pages) {
                        *page = slots.slot(Nth(n)).share()
                    }
                });
                new.slots.with(at, |slots, _| {
                    for (n, page) in (first..).zip(&mut pages) {
                        slots.put(Nth(n), mem::replace(page, PageSlot::empty()))
                    }
                })
            }
            next = nr.next()
        }
        Ok(())
    }
}
/// Nobody can write to the `old` one meanwhile, because more than one has it.
fn copy_page<S: Sys>(old: Frame, new: &Counted<S>) {
    #[expect(
        clippy::disallowed_methods,
        reason = "whole pages, and nobody writes to either"
    )]
    // SAFETY: a frame each. The set keeps the old one, and nobody else has the new one.
    unsafe {
        let bytes = if wrong!(ACopyIsHalfAPage) {
            PAGE / 2
        } else {
            PAGE
        };
        S::A::window(old).copy_to_nonoverlapping(S::A::window(new.frame()), bytes)
    };
    S::count(Count::PageCopied)
}
/// Before any page of the mapping may be run.
fn publish_code<S: Sys, H: Level>(at: &mut At<'_, H>, start: UserVa, mapping: &Mapping<S>) {
    let Some(mut turns) = Turns::of(start, mapping).filter(|_| !wrong!(CodeNotPublished)) else {
        return;
    };
    if wrong!(ACutPublishesOtherPages) {
        turns.left = turns.left.map(|left| Part {
            first: Nth(0),
            ..left
        })
    }
    while let Some(turn) = turns.next(at) {
        for (_, n) in turn.each() {
            let frame = turns.front.slots.with(at, |slots, _| slots.slot(n).frame());
            frame.map_or((), S::A::publish_code)
        }
    }
}
/// Which page of a set, counted from the first that `map` made.
#[derive(Clone, Copy)]
struct Nth(usize);
impl Nth {
    fn block(self) -> BlockNr {
        BlockNr(self.0 / SLOTS)
    }
    /// Bare: an index into its block.
    fn place(self) -> usize {
        self.0 % SLOTS
    }
}
/// What a set has for one page.
enum Found {
    /// Nobody has touched it, nor any other page of its block.
    NoBlock,
    /// Nobody has touched it.
    Nothing,
    /// Others have it too, or it's an image's.
    Shared(Frame),
    Own,
}
impl<S: Sys> Slots<S> {
    /// The first block that is there, from this one on.
    fn block_from(&self, nr: BlockNr) -> Option<BlockNr> {
        self.blocks.starting_at(&nr).map(|(nr, _)| *nr)
    }
    fn add(&mut self, nr: BlockNr, NewBlock(room, block): NewBlock<S>) {
        let old = self.blocks.insert(room, nr, block);
        check(old.is_none(), "PAGE: a block takes the place of another")
    }
    fn find(&self, n: Nth) -> Found {
        if self.blocks.get(&n.block()).is_none() {
            return Found::NoBlock;
        }
        let page = self.slot(n);
        match page.frame() {
            None => Found::Nothing,
            Some(frame) if page.is_shared() || wrong!(LastHolderCopies) => Found::Shared(frame),
            Some(_) => Found::Own,
        }
    }
    /// In a block that is there. It's empty if nobody has touched the page.
    fn slot(&self, n: Nth) -> &PageSlot<S> {
        let block = self.blocks.get(&n.block());
        let slot = block.and_then(|block| block.slots().get(n.place()));
        must(slot, NO_SLOT)
    }
    /// Another page is there from now on. No entry has the old one any more, but a CPU may still use it, so
    /// `out` keeps it until every CPU has flushed. This is the only way to a page's end while its space lives (PAGE).
    fn replace(&mut self, n: Nth, new: PageSlot<S>, out: &mut Shootdown<'_, S>) {
        let old = mem::replace(self.slot_mut(n), new);
        if wrong!(CountGoesBeforeTheFlush) {
            return;
        }
        check(out.add(old).is_ok(), "there is room for this part")
    }
    /// Where none was.
    fn put(&mut self, n: Nth, new: PageSlot<S>) {
        let old = mem::replace(self.slot_mut(n), new);
        check(
            old.frame().is_none(),
            "PAGE: a page takes the place of another",
        )
    }
    fn slot_mut(&mut self, n: Nth) -> &mut PageSlot<S> {
        let block = self.blocks.get_mut(&n.block());
        let slot = block.and_then(|block| block.slots_mut().get_mut(n.place()));
        must(slot, NO_SLOT)
    }
}
const NO_SLOT: &str = "PAGE: nobody has touched this block";

impl<S: Sys> Pooled for Space<S> {
    /// Its tables go with its fields.
    fn last(&mut self, _: &mut At<'_, Drain>) {
        check(
            !self.is_active(),
            "PAGE: a space ended on a CPU that uses it",
        );
    }
}
impl<S: Sys> Space<S> {
    /// An empty one.
    pub fn new(at: &mut At<'_, Top>) -> Result<Ref<Space<S>>, NoMemory> {
        let memory = S::memory();
        let table = memory.frames.take(at)?;
        // SAFETY: it's zeroed and new, and the space keeps it for as long as the root.
        let root = unsafe { S::A::new_root(table.frame()) };
        // The kernel's half is new.
        S::A::publish_entries();
        let space = Space {
            layout: RwMutex::new(Layout::new()),
            tables: Locked::new(Tables::new(table)),
            root,
        };
        Ref::new(at, &memory.spaces, space)
    }
    /// From now on this CPU's user addresses mean this space. It notes that in
    /// [`CpuHead::space`](carrick_arch::CpuHead::space), where a [`Transfer`](crate::Transfer) looks
    /// to see whether the CPU's own copy would reach the right one.
    ///
    /// # Safety
    /// This CPU keeps a `Ref` to the space until it activates another, or calls `deactivate`.
    pub unsafe fn activate(&self) {
        // SAFETY: the caller keeps the space, and with it every table.
        unsafe {
            S::A::activate(&self.root);
            S::A::cpu().set_space((&raw const *self).cast());
        }
    }
    /// This CPU has no user addresses now, so nobody needs to interrupt it for a flush.
    pub fn deactivate() {
        S::A::activate_kernel();
        // SAFETY: that was just now, on this CPU.
        unsafe { S::A::cpu().set_space(null()) }
    }
    /// Is it the one that this CPU's user addresses mean?
    pub fn is_active(&self) -> bool {
        S::A::cpu().space() == (&raw const *self).cast()
    }
    pub(crate) fn root(&self) -> &<S::A as Arch>::Root {
        &self.root
    }
    /// Takes addresses, and no memory for pages: each comes with its first touch, and is all zeros. If it fails, nothing
    /// has changed.
    pub fn map(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        m: NewMapping<S>,
    ) -> Result<UserVa, MapError> {
        // Before any memory is taken, because a program chooses the length.
        let given = match m.at {
            Where::Anywhere => None,
            Where::Near(start) | Where::IfFree(start) | Where::Over(start) => Some(start),
        };
        let range = whole(given.unwrap_or(UserVa::LOWEST), m.pages);
        let range = range.ok_or(if given.is_none() && m.pages.0 > 0 {
            MapError::NoRoom
        } else {
            MapError::Refused
        })?;
        if m.rights.is_some_and(|rights| rights.write) {
            m.promise.can_be_kept::<S>(m.pages)?
        }
        if wrong!(MapTakesOutFirst) && matches!(m.at, Where::Over(_)) {
            self.unmap(at, me, range)?
        }
        let holds = match m.what {
            Mapped::Reserved => Holds::Nothing,
            Mapped::Private(None) => Holds::zeros(at)?,
            #[expect(clippy::todo, reason = "slice 3: objects")]
            Mapped::Private(Some(_)) | Mapped::Shared(..) => todo!("slice 3: objects"),
        };
        let mapping = Mapping {
            pages: m.pages,
            rights: m.rights.filter(|_| matches!(holds, Holds::Private { .. })),
            promise: m.promise,
            holds,
        };
        let room = Vacant::new(at)?;
        self.layout.write(at, me, |layout, at| {
            let is_free = |range: VaRange| layout.first_in(range).is_none();
            let range = match m.at {
                Where::Near(_) if is_free(range) => range,
                Where::Anywhere | Where::Near(_) => layout.gap(m.pages).ok_or(MapError::NoRoom)?,
                Where::IfFree(_) if !is_free(range) && !wrong!(IfFreeGoesOver) => {
                    return Err(MapError::Taken);
                }
                Where::IfFree(_) | Where::Over(_) => range,
            };
            self.take_out(at, layout, range)?;
            layout.mappings.insert(room, range.start, mapping);
            Ok(range.start)
        })
    }
    /// The program's heap is here from now on, with nothing in it.
    pub fn begin_heap(&self, at: &mut At<'_, Top>, me: &Current<'_, S>, start: UserVa) {
        let heap = Heap { start, end: start };
        self.layout
            .write(at, me, |layout, _| layout.heap = Some(heap))
    }
    /// Moves the end of the heap, if that can be, and says where it is then. `None` only asks for that. The answer is `None`
    /// if there is no heap.
    ///
    /// New pages are zeros and may be written. They need as many free places and one more, so that nobody runs from the
    /// heap into another mapping. Whatever is mapped behind a new end is gone, whoever mapped it. But if nothing is there,
    /// the end stays. So it is on Linux.
    pub fn move_heap(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        to: Option<UserVa>,
    ) -> Option<UserVa> {
        self.layout.write(at, me, |layout, at| {
            let heap = layout.heap?;
            let moved = to.filter(|to| self.fit_heap(at, layout, heap, *to).is_ok());
            let end = moved.unwrap_or(heap.end);
            layout.heap = Some(Heap { end, ..heap });
            Some(end)
        })
    }
    /// If it fails, nothing has changed.
    fn fit_heap(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        heap: Heap,
        to: UserVa,
    ) -> Result<(), MapError> {
        if to < heap.start {
            return Err(MapError::Refused);
        }
        // The bytes that the heap still has in its last page stay.
        let up = |va: UserVa| {
            let page = PAGE as u64;
            let up = va.get().next_multiple_of(page);
            let loses = va < heap.end && up > va.get() && wrong!(TheHeapsLastPageGoesToo);
            UserVa::new(if loses { up - page } else { up })
        };
        let (old, new) = (up(heap.end), up(to));
        let (old, new) = (old.ok_or(MapError::NoRoom)?, new.ok_or(MapError::NoRoom)?);
        let pages = Pages(index(old.get().abs_diff(new.get()) / PAGE as u64));
        if new > old {
            let start = old;
            let apart = usize::from(!wrong!(TheHeapTouchesOthers));
            let free = whole(start, Pages(pages.0 + apart)).ok_or(MapError::NoRoom)?;
            if layout.first_in(free).is_some() {
                return Err(MapError::Taken);
            }
            Promise::Wanted.can_be_kept::<S>(pages)?;
            layout.grow(at, VaRange { start, pages }, HEAP)?
        } else if new < old {
            let gone = VaRange { start: new, pages };
            if layout.first_in(gone).is_none() && !wrong!(TheHeapGivesBackNothing) {
                return Err(MapError::Refused);
            }
            self.take_out(at, layout, gone)?
        }
        Ok(())
    }
    /// Makes entries for a mapping that has none. Only those pages get one that are there and have a page table.
    fn show(&self, at: &mut At<'_, LayoutL>, start: UserVa, mapping: &Mapping<S>, rights: Rights) {
        if rights.execute && !wrong!(ShownCodeNotPublished) {
            publish_code(at, start, mapping)
        }
        let Some(mut turns) = Turns::of(start, mapping) else {
            return;
        };
        while let Some(turn) = turns.next(at) {
            turns.front.slots.with(at, |slots, at| {
                self.tables.with(at, |tables, _| {
                    for (va, n) in turn.each() {
                        let page = slots.slot(n);
                        if page.frame().is_some() {
                            tables.fill(va, page, rights, None)
                        }
                    }
                    tables.publish()
                })
            })
        }
    }
    /// Whatever is mapped in `range` is gone when it returns, on every CPU too. Nothing need be there. It only
    /// fails if `range` begins and ends inside one mapping, because then the list gets longer.
    pub fn unmap(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Result<(), MapError> {
        let range = whole(range.start, range.pages).ok_or(MapError::Refused)?;
        self.layout
            .write(at, me, |layout, at| self.take_out(at, layout, range))?;
        Ok(())
    }
    /// If it fails, nothing has changed.
    fn take_out(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        range: VaRange,
    ) -> Result<(), NoMemory> {
        // The room of what is gone does for one end.
        let more = layout.cuts(range) == [true, true] && layout.all_one(range);
        let mut rooms = Rooms::new(at, more.into())?;
        let mut old = Shootdown::new(self);
        while let Some((start, mapping)) = layout.take_from(range, &mut rooms) {
            let Some(mut turns) = Turns::of(start, &mapping) else {
                continue;
            };
            while let Some(turn) = turns.next(at) {
                if old.room() < turn.range.pages.0 {
                    old.release(at)
                }
                turns.front.slots.with(at, |slots, at| {
                    self.tables.with(at, |tables, _| {
                        for (va, n) in turn.each() {
                            tables.change(va, slots.slot(n), None, &mut old);
                            if !wrong!(HeapKeepsOldBytes) {
                                slots.replace(n, PageSlot::empty(), &mut old)
                            }
                        }
                    })
                })
            }
        }
        if !wrong!(ShootdownIsDropped) {
            old.release(at)
        }
        Ok(())
    }
    /// `None` takes away every right. What a page holds stays. When it returns, every CPU does as the new rights say.
    ///
    /// From the lowest page on. If it comes to one that isn't mapped, or to a mapping that can't have these rights, it
    /// stops there, and what came before has them. So it is on Linux. Without memory nothing changes.
    pub fn protect(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
        to: Option<Rights>,
    ) -> Result<(), MapError> {
        let range = whole(range.start, range.pages).ok_or(MapError::Refused)?;
        self.layout.write(at, me, |layout, at| {
            let ends = layout.cuts(range).into_iter().filter(|cut| *cut).count();
            let mut rooms = Rooms::new(at, ends)?;
            let mut old = Shootdown::new(self);
            let mut next = Some(range);
            let mut done = Ok(());
            while let Some(range) = next {
                done = layout.may_all_get(range, to);
                if done.is_err() {
                    break;
                }
                let taken = layout.take_from(range, &mut rooms);
                let (start, mut mapping) = must(taken, "its first page is mapped");
                self.change(at, start, &mapping, to, &mut old);
                mapping.rights = to;
                let pages = Pages(range.pages.0 - mapping.pages.0);
                next = (pages.0 > 0).then(|| VaRange {
                    start: page_of(range, mapping.pages.0),
                    pages,
                });
                layout.mappings.insert(rooms.get(), start, mapping);
            }
            old.release(at);
            done
        })
    }
    /// From the rights that a mapping has to others.
    fn change(
        &self,
        at: &mut At<'_, LayoutL>,
        start: UserVa,
        mapping: &Mapping<S>,
        to: Option<Rights>,
        out: &mut Shootdown<'_, S>,
    ) {
        match (mapping.rights, to) {
            (None, Some(rights)) => self.show(at, start, mapping, rights),
            (old, _) => {
                let runs = |rights: Option<Rights>| rights.is_some_and(|r| r.execute);
                if runs(to) && !runs(old) {
                    publish_code(at, start, mapping)
                }
                let Some(mut turns) = Turns::of(start, mapping) else {
                    return;
                };
                while let Some(turn) = turns.next(at) {
                    self.change_turn(at, turns.front, turn, to, out)
                }
            }
        }
    }
    fn change_turn(
        &self,
        at: &mut At<'_, LayoutL>,
        front: &Front<S>,
        turn: Part,
        to: Option<Rights>,
        out: &mut Shootdown<'_, S>,
    ) {
        front.slots.with(at, |slots, at| {
            self.tables.with(at, |tables, _| {
                for (va, n) in turn.each() {
                    tables.change(va, slots.slot(n), to, out)
                }
            })
        })
    }
    /// A copy for a new process. Its page tables are empty.
    ///
    /// Both have each page from now on, until one of them writes to it. So first of all no CPU may write to any
    /// through an old entry, and only then does the new space count them. Memory can't run out after the first entry
    /// has changed, so without memory this space stays as it was. A kill can come at any time, and is noticed within
    /// `AT_ONCE` pages. Then some pages have lost the right to write, and get it back at the next write.
    pub fn duplicate(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<Ref<Space<S>>, NoFork> {
        let new = Space::new(at)?;
        #[cfg(carrick_planted)]
        if wrong!(AForkFlushesAlone) {
            let theirs = self.share_in_two_holds(at, me)?;
            new.layout.write(at, me, |layout, _| *layout = theirs);
            return Ok(new);
        }
        // Alone, until every CPU has flushed. A second fork would find nothing to flush, and share pages that a CPU may
        // still write to. And whoever touched a new page in between would bring a block that the child hasn't got.
        let theirs = if wrong!(ForksGoTogether) {
            self.layout
                .read(at, me, |layout, at| self.share_all(at, me, layout))
        } else {
            self.layout
                .write(at, me, |layout, at| self.share_all(at, me, layout))
        }?;
        // Nobody else has it yet.
        new.layout.write(at, me, |layout, _| *layout = theirs);
        Ok(new)
    }
    /// As [`share_all`](Space::share_all), but the list is let go while the CPUs flush. Only for mappings that nobody
    /// has cut.
    #[cfg(carrick_planted)]
    fn share_in_two_holds(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<Layout<S>, NoFork> {
        let mut old = Shootdown::new(self);
        let theirs = self.layout.write(at, me, |layout, at| {
            let (theirs, _) = layout.like_this(at, me)?;
            self.freeze(at, me, layout, &mut old)?;
            Ok::<_, NoFork>(theirs)
        })?;
        old.release(at);
        self.layout.write(at, me, |layout, at| {
            for (start, mapping) in layout.each() {
                let (_, other) = must(theirs.at(start), "each has one like it");
                if let (Holds::Private { front: ours, .. }, Holds::Private { front: new, .. }) =
                    (&mapping.holds, &other.holds)
                {
                    ours.share(at, me, new)?
                }
            }
            Ok::<_, NoFork>(())
        })?;
        Ok(theirs)
    }
    /// The mappings of a new space, which has all our pages too.
    fn share_all(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &Layout<S>,
    ) -> Result<Layout<S>, NoFork> {
        let mut old = Shootdown::new(self);
        if wrong!(ForkLowersFirst) {
            let all = self.freeze(at, me, layout, &mut old);
            old.release(at);
            all?
        }
        let (theirs, sets) = layout.like_this(at, me)?;
        let all = self.freeze(at, me, layout, &mut old);
        if wrong!(ForkDoesntFlush) {
            old.pretend()
        } else {
            old.release(at)
        }
        // Only now, because every CPU has to know of the entries that did change.
        all?;
        let mut next = null();
        while let Some((set, (ours, new))) = sets.starting_at(&next) {
            if !wrong!(ChildGetsEmptyPages) {
                ours.share(at, me, new)?
            }
            next = set.wrapping_byte_add(1)
        }
        if cfg!(debug_assertions) {
            self.audit(at, me, layout)?
        }
        Ok(theirs)
    }
    /// No entry allows a write to a page that anybody else has.
    fn audit(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &Layout<S>,
    ) -> Result<(), Killed> {
        for (start, mapping) in layout.each() {
            let Some(mut turns) = Turns::of(start, mapping) else {
                continue;
            };
            while let Some(turn) = turns.next(at) {
                goes_on(me)?;
                turns.front.slots.with(at, |slots, at| {
                    self.tables.with(at, |tables, _| {
                        for (va, n) in turn.each() {
                            let now = tables.look(va).ok().flatten();
                            let writes = now.is_some_and(|now| now.write);
                            let shared = slots.slot(n).is_shared();
                            check(
                                !(writes && shared),
                                "PAGE: a shared page may still be written",
                            )
                        }
                    })
                })
            }
        }
        Ok(())
    }
    /// Nobody may write to any page, once `old` is released. It has to be, also after a kill.
    fn freeze(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &Layout<S>,
        old: &mut Shootdown<'_, S>,
    ) -> Result<(), Killed> {
        for (start, mapping) in layout.each() {
            let Some(mut turns) = Turns::of(start, mapping) else {
                continue;
            };
            let to = mapping.rights.map(|rights| Rights {
                write: false,
                ..rights
            });
            while let Some(turn) = turns.next(at) {
                goes_on(me)?;
                self.change_turn(at, turns.front, turn, to, old)
            }
        }
        Ok(())
    }
    /// After a CPU has refused this access: makes it possible, or says why it can't be. `Fault` is the program's
    /// own mistake.
    pub fn resolve<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
    ) -> Result<(), AccessError> {
        self.with_page(at, me, va, access, |_| {})
    }
    /// The same, and then `f` gets the page before anything can change that. `f` only moves bytes. It sees the page
    /// through the kernel's own window, so it doesn't matter whose space this is, nor what this CPU still knows of it.
    ///
    /// The list is held alone, from the last look at the page until its new entry is there. In between every CPU
    /// has to flush, and nobody waits for that under a spinlock. So the list is all that keeps a second thread
    /// from repairing the same page.
    ///
    /// No memory is taken meanwhile. If any is missing, the list is let go, and once the memory is there, it all begins
    /// again with a new look. So each round but the first comes after memory that was there.
    pub(crate) fn with_page<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
        f: impl Fn(&Racy<'_>) -> R,
    ) -> Result<R, AccessError> {
        let mut has = Supplies::none();
        loop {
            let early = if wrong!(BreaksBesideAnother) {
                self.layout.read(at, me, |layout, at| {
                    self.repair(at, layout, va, access, &mut has).map(drop)
                })
            } else {
                Ok(())
            };
            let done = early.and_then(|()| {
                self.layout.write(at, me, |layout, at| {
                    let frame = self.repair(at, layout, va, access, &mut has)?;
                    // SAFETY: a page of RAM. Its set keeps it as long as the list is held, and all its uses are
                    // atomic, or a program's.
                    Ok(f(&unsafe { Racy::new(S::A::window(frame), PAGE) }))
                })
            });
            match done {
                Ok(done) => return Ok(done),
                Err(NotYet::Never(why)) => return Err(why),
                Err(NotYet::Lacks(needs)) => has.take(at, needs)?,
            }
        }
    }
    /// Which frame it is. If it fails, nothing has changed.
    fn repair(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &Layout<S>,
        va: UserVa,
        access: Access,
        has: &mut Supplies<S>,
    ) -> Result<Frame, NotYet> {
        const NO: NotYet = NotYet::Never(AccessError::Fault { done: 0 });
        let (start, mapping) = layout.at(va).ok_or(NO)?;
        let rights = mapping.rights.filter(|rights| may(*rights, access));
        let (Some(rights), Holds::Private { front, first }) = (rights, &mapping.holds) else {
            return Err(NO);
        };
        let n = index((va.get() - start.get()) / PAGE as u64);
        let pages = mapping.pages;
        let page = Place {
            va: page_of(VaRange { start, pages }, n),
            front,
            n: Nth(first.0 + n),
        };
        let there = self.tables.with(at, |tables, _| tables.look(page.va));
        let trusts = wrong!(ATouchLooksOnce) && has.page.is_some();
        if !trusts && there.is_ok_and(|now| now.is_some_and(|now| may(now, access))) {
            // Somebody else has repaired it, or this CPU refused by what it still knew. A program that comes back
            // to it looks again (DESIGN.md D7).
            if wrong!(StaleRefusalIsAFault) {
                return Err(NO);
            }
            return Ok(self.frame_of(at, &page));
        }
        let mut found = front.slots.with(at, |slots, _| slots.find(page.n));
        if trusts && !matches!(found, Found::NoBlock) {
            found = Found::Nothing
        }
        let needs = Needs {
            page: match found {
                Found::NoBlock | Found::Nothing => true,
                Found::Shared(_) => matches!(access, Access::Write),
                Found::Own => false,
            },
            block: matches!(found, Found::NoBlock),
            tables: there.err().unwrap_or(Missing(0)),
        };
        if !has.enough(&needs) {
            if wrong!(BreakTakesOutFirst) && !needs.block {
                self.replace(at, &page, None, None, has)
            }
            return Err(NotYet::Lacks(needs));
        }
        // Nothing can fail from here on.
        if let Some(block) = has.block.take_if(|_| needs.block) {
            front
                .slots
                .with(at, |slots, _| slots.add(page.n.block(), block))
        }
        let new = has.page.take_if(|_| needs.page);
        if let Some(new) = &new {
            if let Found::Shared(old) = found {
                copy_page(old, new);
                if wrong!(ACopyKeepsTheOldPage) {
                    #[expect(clippy::mem_forget, reason = "that's the mistake")]
                    mem::forget(front.slots.with(at, |slots, _| slots.slot(page.n).share()));
                }
            }
            // Before any entry says that it may run.
            let forgets = match found {
                Found::Shared(_) => wrong!(CopiedCodeNotPublished),
                Found::NoBlock | Found::Nothing | Found::Own => wrong!(ZerosNotPublished),
            };
            if rights.execute && !forgets {
                S::A::publish_code(new.frame())
            }
        }
        self.replace(at, &page, new, Some(rights), has);
        Ok(self.frame_of(at, &page))
    }
    /// The page is there.
    fn frame_of(&self, at: &mut At<'_, LayoutL>, page: &Place<'_, S>) -> Frame {
        let slots = &page.front.slots;
        let frame = slots.with(at, |slots, _| slots.slot(page.n).frame());
        must(frame, "PAGE: an entry for a page that isn't there")
    }
    /// Gives the page a new entry with these rights. If there is a `new` one, that takes its place in the set.
    ///
    /// The old entry out, a flush, and only then the new one: no two CPUs may have different pages here (Arm DDI
    /// 0487N.a, D8.17.2, R_WHZWS). A page that nobody has touched has no old entry, and then nobody flushes.
    fn replace(
        &self,
        at: &mut At<'_, LayoutL>,
        page: &Place<'_, S>,
        new: Option<Counted<S>>,
        to: Option<Rights>,
        has: &mut Supplies<S>,
    ) {
        let Place { va, front, n } = *page;
        let mut old = Shootdown::new(self);
        let forgets = match new {
            Some(_) => wrong!(BreakDoesntFlush),
            None => wrong!(RaisedRightDoesntFlush),
        };
        front.slots.with(at, |slots, at| {
            self.tables.with(at, |tables, _| {
                tables.change(va, slots.slot(n), None, &mut old)
            });
            if let Some(new) = new {
                slots.replace(n, PageSlot::new(PageRef::Ram(new)), &mut old)
            }
        });
        if forgets {
            old.pretend()
        } else {
            old.release(at)
        }
        let Some(rights) = to else { return };
        front.slots.with(at, |slots, at| {
            self.tables.with(at, |tables, _| {
                tables.fill(va, slots.slot(n), rights, Some(&mut has.tables));
                tables.publish()
            })
        })
    }
}

/// A page of the program, and where it is in its set.
struct Place<'f, S: Sys> {
    va: UserVa,
    front: &'f Front<S>,
    n: Nth,
}
/// What it takes to make a page usable, besides what is there.
struct Needs {
    /// The page itself, or a copy of it.
    page: bool,
    block: bool,
    tables: Missing,
}
/// Memory for a repair, taken while nothing is held. What is left over goes back.
struct Supplies<S: Sys> {
    page: Option<Counted<S>>,
    block: Option<NewBlock<S>>,
    tables: Spare<S>,
}
impl<S: Sys> Supplies<S> {
    const fn none() -> Supplies<S> {
        Supplies {
            page: None,
            block: None,
            tables: Spare::none(),
        }
    }
    fn enough(&self, needs: &Needs) -> bool {
        (self.page.is_some() || !needs.page)
            && (self.block.is_some() || !needs.block)
            && self.tables.covers(needs.tables)
    }
    fn take<H: MaySleep>(&mut self, at: &mut At<'_, H>, needs: Needs) -> Result<(), NoMemory> {
        if needs.page && self.page.is_none() {
            if wrong!(TouchTakesTwoFrames) {
                drop(S::memory().frames.take(at)?)
            }
            self.page = Some(S::memory().frames.take(at)?)
        }
        if needs.block && self.block.is_none() {
            let block = NewBlock::take(at);
            #[cfg(carrick_planted)]
            if block.is_err() && wrong!(ATouchLosesItsFrame) {
                #[expect(clippy::mem_forget, reason = "that's the mistake")]
                mem::forget(self.page.take())
            }
            self.block = Some(block?)
        }
        if !self.tables.covers(needs.tables) {
            self.tables = Spare::new(at, needs.tables)?
        }
        Ok(())
    }
}
/// Why a page can't be used at this moment.
enum NotYet {
    /// It can, once this is there.
    Lacks(Needs),
    Never(AccessError),
}

/// Why a user address couldn't be used.
#[derive(Debug)]
pub enum AccessError {
    Killed(Killed),
    /// There is no memory for a page of *this* space. If a program needed the page, it ends. If the space is a
    /// new one that nobody runs in yet, only its making fails. The type can't tell the two apart, so whoever
    /// began the access does.
    NoMemory,
    /// `done` bytes were copied before it.
    Fault {
        /// Bare: a count of bytes.
        done: usize,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// Not for the mapping itself, or not for all of its pages at once: [`Promise`].
    NoMemory,
    /// Nothing that large is free.
    NoRoom,
    /// Something is there.
    Taken,
    /// The object can't give these rights, or part of the range isn't mapped. Or it isn't whole pages
    /// in the user half.
    Refused,
}
impl From<NoMemory> for AccessError {
    fn from(_: NoMemory) -> Self {
        AccessError::NoMemory
    }
}
impl From<NoMemory> for NoFork {
    fn from(_: NoMemory) -> Self {
        NoFork::NoMemory
    }
}
impl From<Killed> for NoFork {
    fn from(why: Killed) -> Self {
        NoFork::Killed(why)
    }
}
impl From<NoMemory> for MapError {
    fn from(_: NoMemory) -> Self {
        MapError::NoMemory
    }
}
#[derive(Debug)]
pub enum NoFork {
    NoMemory,
    Killed(Killed),
}

pub struct NewMapping<S: Sys> {
    pub at: Where,
    pub pages: Pages,
    /// `None` if nothing may be done there, until somebody changes that.
    pub rights: Option<Rights>,
    pub promise: Promise,
    pub what: Mapped<S>,
}
/// Where a new mapping goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Where {
    /// The highest free place, and nothing below [`UserVa::LOWEST`].
    Anywhere,
    /// Here if nothing is there, and otherwise as if no place was given.
    Near(UserVa),
    /// Here, or it's [`MapError::Taken`].
    IfFree(UserVa),
    /// Here. Whatever was there is gone.
    Over(UserVa),
}
/// Whether there has to be memory for all of a mapping at once, as soon as somebody may write to it. Each is looked at by
/// itself, so together they may want more than there is, and then a program can find none at a touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Promise {
    /// One that is longer than all of the machine's memory is refused.
    Wanted,
    /// The program knows that it may find none.
    Waived,
}
impl Promise {
    fn can_be_kept<S: Sys>(self, pages: Pages) -> Result<(), MapError> {
        let too_many = pages.0 > S::memory().frames.all().0;
        if self == Promise::Wanted && too_many && !wrong!(PromisesWhatNeverFits) {
            return Err(MapError::NoMemory);
        }
        Ok(())
    }
}
/// Offsets are in pages.
pub enum Mapped<S: Sys> {
    /// Takes up addresses, and nothing else.
    Reserved,
    /// Private pages over an object, or over zeros.
    Private(
        /// Bare until #4616: an offset in the object, in pages.
        Option<(Ref<MemObject<S>>, u64)>,
    ),
    Shared(
        Ref<MemObject<S>>,
        /// Bare until #4616: an offset in the object, in pages.
        u64,
    ),
}

/// Pages that spaces can map: a file's, or shared memory.
#[expect(dead_code, reason = "slice 3: objects")]
pub struct MemObject<S: Sys> {
    pages: Gate<PageMap<S>, PagesL, S>,
    back: Back,
}
impl<S: Sys> Pooled for MemObject<S> {
    #[expect(clippy::todo, reason = "slice 3: objects")]
    fn last(&mut self, _: &mut At<'_, Drain>) {
        todo!("slice 3: objects")
    }
}
/// What an absent page of the object holds.
#[derive(Clone, Copy, Debug)]
pub enum Back {
    Zero,
    Image { first: Frame },
}
/// The size, and who maps it, are in here too.
struct PageMap<S: Sys> {
    pages: PhantomData<PageRef<S>>,
}
#[expect(clippy::todo, reason = "slice 3: objects")]
impl<S: Sys> State for PageMap<S> {
    /// This page has settled: it is present, or it is certain that it can't be.
    ///
    /// Bare until #4616: which page of the object.
    type Want = u64;
    type Got = Option<PageRef<S>>;
    const NAME: &'static str = "a page";
    fn ready(&self, _: &u64) -> bool {
        todo!("slice 3: objects")
    }
    fn take(&mut self, _: &u64) -> Option<PageRef<S>> {
        todo!("slice 3: objects")
    }
}
