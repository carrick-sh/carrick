//! Address spaces.
use crate::{
    About, Counted, Map, Mapped, NoMemory, PageNr, PageRef, Pooled, Ref, Sys, Vacant,
    frames::PageSlot,
    object::{Below, Brings, Copied},
    tables::{Missing, Shootdown, Spare, Tables},
};
use carrick_arch::{Access, Arch, Frame, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_sync::{
    At, ChangeL, Current, Drain, Ended, Killed, LayoutL, Locked, MaySleep, MayWaitForever, Mutex,
    RwMutex, TablesL, Top, Until,
};
use carrick_wire::{Count, Noted, Racy, StartError, check, index, must, stop, wrong};
use core::{iter, mem, ptr::null};

pub struct Space<S: Sys> {
    /// Whoever changes what is mapped, or copies it, has this all the while. So nobody else changes it in between, though
    /// `layout` is let go now and then for those who only touch a page.
    change: Mutex<Notes, ChangeL, S>,
    layout: RwMutex<Layout<S>, LayoutL, S>,
    /// The root of `tables`, which never changes. A CPU that switches to it needs no lock. It goes before them,
    /// because they have to live as long as it does.
    root: <S::A as Arch>::Root,
    tables: Locked<Tables<S>, TablesL, S>,
}
/// What is mapped where, and the pages there. No two mappings overlap.
struct Layout<S: Sys> {
    mappings: Map<UserVa, Mapping<S>, S, Gaps>,
    front: Front<S>,
}
/// Two addresses that a personality keeps with what is mapped, such as where a program's heap begins and ends. They mean
/// nothing here. A copy of the space has the same.
pub type Notes = Option<[UserVa; 2]>;
/// What a personality keeps with a mapping. It means nothing here, but two mappings with different ones never become one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mark(pub u8);
type Room<S> = Vacant<UserVa, Mapping<S>, S, Gaps>;
/// Which pages of its own it has is in the [`Front`], by their addresses. So any part of a mapping is one like it.
struct Mapping<S: Sys> {
    pages: Pages,
    /// `None` if nothing may be done there. So it is if there are no pages.
    rights: Option<Rights>,
    mark: Mark,
    /// Somebody has touched a page of it, or of what it was a part of.
    is_touched: bool,
    /// What a page shows as long as it has none of its own.
    what: Mapped<S>,
}
impl<S: Sys> Clone for Mapping<S> {
    fn clone(&self) -> Mapping<S> {
        self.cut(Pages(0), self.pages)
    }
}
impl<S: Sys> Mapping<S> {
    /// So many `pages` of it, behind the first `skipped` ones.
    fn cut(&self, skipped: Pages, pages: Pages) -> Mapping<S> {
        Mapping {
            pages,
            what: self.what.behind(skipped),
            ..*self
        }
    }
    /// Whether `next`, which begins where this one ends, is more of the same.
    fn goes_on_in(&self, next: &Mapping<S>) -> bool {
        let pages = if wrong!(TheNextOnesLengthCounts) {
            next.pages
        } else {
            self.pages
        };
        (self.rights, self.mark) == (next.rights, next.mark)
            && self.what.goes_on_in(pages, &next.what)
    }
    fn part(&self, start: UserVa) -> Part {
        Part {
            range: VaRange {
                start,
                pages: self.pages,
            },
            rights: self.rights,
            most: self.what.most(),
            mark: self.mark,
            is_touched: self.is_touched,
        }
    }
    /// What goes to the place of a page, `before` pages behind the first one, where the space has nothing yet. `needs` is what
    /// that takes in any case.
    fn begins_with(
        &self,
        at: &mut At<'_, LayoutL>,
        before: Pages,
        access: Access,
        needs: &Needs,
        has: &mut Supplies<S>,
    ) -> Result<Does<S>, NotYet> {
        let copies = matches!(access, Access::Write) || wrong!(AReadTakesACopy);
        Ok(match self.what.below(before) {
            Below::Zeros => Does::Fill(None),
            Below::Image(old) if copies => Does::Fill(Some(Copied::all_of(old))),
            Below::Image(its) => Does::Show(PageRef::Image(its)),
            Below::Damaged(its) => Does::Fill(Some(its)),
            Below::Nothing if wrong!(PastTheEndIsZeros) => Does::Fill(None),
            Below::Nothing => return Err(NotYet::Never(TouchError::PastTheEnd)),
            // Everything else has to be there before, so that nobody brings a page and then can't have it.
            Below::Everybodys(_) if !has.enough(needs) => return Err(NotYet::Lacks(*needs)),
            Below::Everybodys(its) => {
                let page = its.get(at, has.for_everybody()).map_err(|lacks| {
                    NotYet::Lacks(Needs {
                        page: lacks.page,
                        their_block: lacks.block,
                        ..*needs
                    })
                });
                Does::Show(page?)
            }
        })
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
/// What is behind so many pages of it, if anything is.
fn behind(range: VaRange, Pages(n): Pages) -> Option<VaRange> {
    let left = range.pages.0.checked_sub(n).filter(|left| *left > 0)?;
    Some(VaRange {
        start: page_of(range, n),
        pages: Pages(left),
    })
}
fn each_page(range: VaRange) -> impl Iterator<Item = UserVa> {
    (0..range.pages.0).map(move |n| page_of(range, n))
}
/// The pages of a range in turns, each short enough for one hold of the lock. What lies in a block that nobody has
/// touched is left out, so a mapping costs what is used of it, however long it is.
struct Turns(Option<VaRange>);
impl Turns {
    /// None at all if the mapping has only addresses.
    fn of<S: Sys>(start: UserVa, mapping: &Mapping<S>) -> Turns {
        let pages = mapping.pages;
        Turns(match mapping.what {
            Mapped::Reserved => None,
            Mapped::Private(_) | Mapped::Shared(_) => Some(VaRange { start, pages }),
        })
    }
    fn next<S: Sys>(&mut self, front: &Front<S>) -> Option<VaRange> {
        let left = self.0?;
        let block = front.block_from(BlockNr::of(left.start))?;
        let untouched = block.start().get().saturating_sub(left.start.get()) / PAGE as u64;
        let left = behind(left, Pages(index(untouched)))?;
        let in_block = SLOTS - place(left.start);
        let pages = Pages(left.pages.0.min(in_block).min(AT_ONCE));
        self.0 = behind(left, pages);
        Some(VaRange { pages, ..left })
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
            front: Front::new(),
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
    /// The same mappings for another space, and a block for each of ours. Nothing is in those yet.
    fn like_this(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
    ) -> Result<Layout<S>, NoFork> {
        let mut new = Layout::new();
        for (start, mapping) in self.each() {
            goes_on(me)?;
            new.mappings
                .insert(Vacant::new(at)?, start, mapping.clone());
        }
        let mut next = BlockNr(0);
        while let Some(nr) = self.front.block_from(next) {
            goes_on(me)?;
            new.front.add(nr, NewBlock::take(at)?);
            next = nr.next()
        }
        Ok(new)
    }
    /// The mapping that has this page, and where it starts.
    fn at(&self, va: UserVa) -> Option<(UserVa, &Mapping<S>)> {
        let (at, mapping) = self.mappings.up_to(&va)?;
        (va.get() < end_of(*at, mapping.pages)).then_some((*at, mapping))
    }
    /// The lowest mapping that has a page in `range`.
    fn first_in(&self, range: VaRange) -> Option<(UserVa, &Mapping<S>)> {
        self.at(range.start).or_else(|| {
            let (at, mapping) = self.mappings.starting_at(&range.start)?;
            (at.get() < end_of(range.start, range.pages)).then_some((*at, mapping))
        })
    }
    /// The same, but only what lies in there.
    fn part_in(&self, range: VaRange) -> Option<Part> {
        let (at, mapping) = self.first_in(range)?;
        let start = at.max(range.start);
        let end = end_of(at, mapping.pages).min(end_of(range.start, range.pages));
        let range = VaRange::up_to(start, end);
        Some(Part {
            range,
            ..mapping.part(start)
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
                Some(right)
                    if (fits(right.about.end) || right.about.widest >= len)
                        && !wrong!(AnyGapWillDo) =>
                {
                    &entry.right
                }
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
    /// Puts one where nothing is. If the one below is alike, they are one from now on. For the one above there is
    /// [`join`](Layout::join), because whoever goes over several mappings isn't there yet.
    fn put(&mut self, rooms: &mut Rooms<S>, start: UserVa, mapping: Mapping<S>) {
        let old = self.mappings.insert(rooms.get(), start, mapping);
        check(old.is_none(), "a mapping takes the place of another");
        self.join(start.get(), rooms)
    }
    /// If two alike mappings meet here, they are one from now on. So the list is only as long as what is in it. Linux does
    /// that too, and a program can tell.
    ///
    /// Bare: an address that may be just behind the user half.
    fn join(&mut self, at: u64, rooms: &mut Rooms<S>) {
        if wrong!(NeighboursStayApart) {
            return;
        }
        let before = at.checked_sub(PAGE as u64).and_then(UserVa::new);
        let (Some(before), Some(at)) = (before, UserVa::new(at)) else {
            return;
        };
        let (Some((start, below)), Some(above)) = (self.at(before), self.mappings.get(&at)) else {
            return;
        };
        if below.goes_on_in(above) {
            let (room, above) = must(self.mappings.take(&at), "it was there just now");
            rooms.put(room);
            let (room, mut one) = must(self.mappings.take(&start), "it was there just now");
            one.pages.0 += above.pages.0;
            one.is_touched |= above.is_touched;
            self.mappings.insert(room, start, one);
        }
    }
    /// The first piece of `range`, which is what goes in one hold of the list. It has up to [`AT_ONCE`] mappings, and as many
    /// pages in the blocks that are there, because each piece whose pages go has a flush of its own. A change of rights is
    /// flushed once, so there it's as many as a block has, and it lets go of the list less often. Where nobody has touched
    /// anything, a piece is as long as that goes on.
    fn piece(&self, range: VaRange, to: &Becomes<'_, S>) -> VaRange {
        let up_to = |end: u64| VaRange::up_to(range.start, end);
        let mut left = match to {
            Becomes::Free | Becomes::New(_) => AT_ONCE,
            Becomes::Other(_) => SLOTS,
        };
        let mut end = range.start.get();
        for _ in 0..AT_ONCE {
            let rest = UserVa::new(end).map(|start| VaRange::up_to(start, range.end()));
            let rest = rest.filter(|rest| rest.pages.0 > 0);
            let Some(part) = rest.and_then(|rest| self.part_in(rest)) else {
                return range;
            };
            let mut turns = Turns(Some(part.range));
            while let Some(turn) = turns.next(&self.front) {
                if turn.pages.0 > left {
                    return up_to(turn.start.get() + (left * PAGE) as u64);
                }
                left -= turn.pages.0
            }
            end = part.range.end()
        }
        up_to(end)
    }
    /// How many places in the list it takes to make this of `range`, beside those of the mappings that go. `piece` is the first
    /// piece of it. All others together need one more, which each gives back when it's joined with the one before.
    ///
    /// Bare: a count of places.
    fn lacks(&self, range: VaRange, piece: VaRange, to: &Becomes<'_, S>) -> usize {
        let goes_on = piece.end() < range.end() && !wrong!(OnlyTheFirstPieceHasRoom);
        // The place of the one that goes does for one end.
        let in_the_middle = self.cuts(piece) == [true, true] && self.all_one(piece);
        match to {
            Becomes::Free => in_the_middle.into(),
            Becomes::New(_) => 1 + usize::from(in_the_middle) + usize::from(goes_on),
            Becomes::Other(..) => {
                let [first, last] = self.cuts(range);
                // Until the last piece there is something behind that isn't changed yet.
                usize::from(first) + usize::from(last || goes_on) + usize::from(goes_on)
            }
        }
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
            let part = all.cut(Pages(0), before);
            self.mappings.insert(rooms.get(), at, part);
        }
        if after.0 > 0 && !wrong!(ACutLosesWhatIsBehind) {
            let others = Pages(before.0 + inside.0);
            let part = all.cut(others, after);
            let at = page_of(
                VaRange {
                    start: at,
                    pages: all.pages,
                },
                others.0,
            );
            self.mappings.insert(rooms.get(), at, part);
        }
        Some((start, all.cut(before, inside)))
    }
}
/// Places in the list, taken before anything in it changes.
struct Rooms<S: Sys>([Option<Room<S>>; 4]);
impl<S: Sys> Rooms<S> {
    /// Bare: a count of places.
    fn new<H: MaySleep>(at: &mut At<'_, H>, n: usize) -> Result<Rooms<S>, NoMemory> {
        let mut rooms = Rooms([const { None }; 4]);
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
    /// More than four are never needed at once: for what is before and behind a new mapping, for that itself, and for its next
    /// piece.
    fn put(&mut self, room: Room<S>) {
        if let Some(place) = self.0.iter_mut().find(|place| place.is_none()) {
            *place = Some(room)
        }
    }
}

/// A space's own pages, by their addresses. So it doesn't matter to them how the mappings around them are cut and joined, and
/// a fork copies each page once.
///
/// They belong to the list, and whoever changes that or a page has it alone. So there is no lock on the pages.
///
/// They are in blocks, and each comes with the first touch of a page in it. So a program may reserve far more than there is.
/// A block goes when no mapping reaches into it any more, and its page table with it. So a program may use one place after the
/// other, and neither it nor a fork pays for those that are gone.
struct Front<S: Sys> {
    blocks: Map<BlockNr, Block<S>, S>,
}
/// The slots of 2 MiB, in a frame of their own. They are as many as one page table has entries, and for the same pages.
pub(crate) struct Block<S: Sys>(Counted<S>);
const SLOTS: usize = PAGE / size_of::<u64>();
/// Which block, counted from address 0.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlockNr(usize);
impl BlockNr {
    fn of(va: UserVa) -> BlockNr {
        BlockNr(index(va.get() / PAGE as u64) / SLOTS)
    }
    /// Its first page. The block is there, so that is in the user half.
    fn start(self) -> UserVa {
        let va = UserVa::new((self.0 * SLOTS * PAGE) as u64);
        must(va, "a block is in the user half")
    }
    fn next(self) -> BlockNr {
        BlockNr(self.0 + 1)
    }
    /// All its addresses. The last one of the highest block is no user address.
    fn range(self) -> VaRange {
        VaRange {
            start: self.start(),
            pages: Pages(SLOTS),
        }
    }
}
/// Bare: an index into its block.
fn place(va: UserVa) -> usize {
    index(va.get() / PAGE as u64) % SLOTS
}
impl BlockNr {
    /// For an object, which counts its pages from 0. And which place in the block.
    ///
    /// Bare: an index into the block.
    pub(crate) fn of_page(PageNr(nr): PageNr) -> (BlockNr, usize) {
        (BlockNr(index(nr) / SLOTS), index(nr) % SLOTS)
    }
}
/// A block without pages, and its place in the list. Both are taken before the lock.
pub(crate) struct NewBlock<S: Sys>(Vacant<BlockNr, Block<S>, S>, Block<S>);
impl<S: Sys> NewBlock<S> {
    fn take<H: MaySleep>(at: &mut At<'_, H>) -> Result<NewBlock<S>, NoMemory> {
        // The frame comes last. So if either is missing, no frame was taken for nothing.
        if wrong!(ABlocksFrameComesFirst) {
            let block = Block(S::memory().frames.take(at)?);
            return Ok(NewBlock(Vacant::new(at)?, block));
        }
        let vacant = Vacant::new(at)?;
        Ok(NewBlock(vacant, Block(S::memory().frames.take(at)?)))
    }
    /// Nobody has touched a page of it.
    pub(crate) fn goes_into(self, all: &mut Map<BlockNr, Block<S>, S>, nr: BlockNr) {
        let NewBlock(room, block) = self;
        let old = all.insert(room, nr, block);
        check(old.is_none(), "PAGE: a block takes the place of another")
    }
}
impl<S: Sys> Block<S> {
    pub(crate) fn slots(&self) -> &[PageSlot<S>; SLOTS] {
        // SAFETY: the frame is this block's alone. It began as zeros, which are empty slots, and
        // nobody writes there in another way.
        unsafe { S::A::window(self.0.frame()).cast().as_ref() }
    }
    pub(crate) fn slots_mut(&mut self) -> &mut [PageSlot<S>; SLOTS] {
        // SAFETY: as above.
        unsafe { S::A::window(self.0.frame()).cast().as_mut() }
    }
}
impl<S: Sys> Drop for Block<S> {
    fn drop(&mut self) {
        self.slots_mut().fill_with(PageSlot::empty)
    }
}
/// Nobody can write to the `old` one meanwhile, because more than one has it.
fn copy_page<S: Sys>(old: Copied, new: &Counted<S>) {
    #[expect(
        clippy::disallowed_methods,
        reason = "pages, and nobody writes to either"
    )]
    // SAFETY: a frame each. The set keeps the old one, and nobody else has the new one.
    unsafe {
        let bytes = if wrong!(ACopyIsHalfAPage) {
            old.len / 2
        } else {
            old.len.min(PAGE)
        };
        S::A::window(old.from).copy_to_nonoverlapping(S::A::window(new.frame()), bytes)
    };
    S::count(Count::PageCopied)
}
/// What a space has of its own for one page.
enum Found {
    /// Nobody has touched it, nor any other page of its block.
    NoBlock,
    /// Nobody has touched it.
    Nothing,
    /// Others have it too, or it's an image's.
    Shared(Frame),
    Own,
}
impl<S: Sys> Front<S> {
    const fn new() -> Front<S> {
        Front { blocks: Map::new() }
    }
    /// The first block that is there, from this one on.
    fn block_from(&self, nr: BlockNr) -> Option<BlockNr> {
        self.blocks.starting_at(&nr).map(|(nr, _)| *nr)
    }
    fn add(&mut self, nr: BlockNr, block: NewBlock<S>) {
        block.goes_into(&mut self.blocks, nr)
    }
    /// Nothing is in it any more. Says how many page tables nobody needs now that it's gone: its own, and one for each 1 GiB
    /// and each 512 GiB around it in which no other block is.
    fn remove(&mut self, nr: BlockNr) -> Missing {
        let block = must(self.blocks.remove(&nr), NO_SLOT);
        if cfg!(debug_assertions) {
            let empty = block.slots().iter().all(|page| page.frame().is_none());
            check(empty, "PAGE: a block goes, and pages are in it");
        }
        let is_alone = |blocks: &usize| {
            let first = BlockNr(nr.0 / blocks * blocks);
            let next = self.block_from(first);
            next.is_none_or(|next| next.0 >= first.0 + blocks) && !wrong!(UpperTablesStay)
        };
        let around = [SLOTS, SLOTS * SLOTS];
        Missing(1 + around.iter().take_while(|blocks| is_alone(blocks)).count())
    }
    fn find(&self, va: UserVa) -> Found {
        if self.blocks.get(&BlockNr::of(va)).is_none() {
            return Found::NoBlock;
        }
        let page = self.slot(va);
        match page.frame() {
            None => Found::Nothing,
            Some(frame) if page.is_shared() || wrong!(LastHolderCopies) => Found::Shared(frame),
            Some(_) => Found::Own,
        }
    }
    /// In a block that is there. It's empty if nobody has touched the page.
    fn slot(&self, va: UserVa) -> &PageSlot<S> {
        let block = self.blocks.get(&BlockNr::of(va));
        let slot = block.and_then(|block| block.slots().get(place(va)));
        must(slot, NO_SLOT)
    }
    /// Another page is there from now on. No entry has the old one any more, but a CPU may still use it, so
    /// `out` keeps it until every CPU has flushed. This is the only way to a page's end while its space lives (PAGE).
    fn replace(&mut self, va: UserVa, new: PageSlot<S>, out: &mut Shootdown<'_, S>) {
        let old = mem::replace(self.slot_mut(va), new);
        if wrong!(CountGoesBeforeTheFlush) {
            return;
        }
        check(out.add(old).is_ok(), "there is room for this part")
    }
    fn slot_mut(&mut self, va: UserVa) -> &mut PageSlot<S> {
        let block = self.blocks.get_mut(&BlockNr::of(va));
        let slot = block.and_then(|block| block.slots_mut().get_mut(place(va)));
        must(slot, NO_SLOT)
    }
    /// The page is there.
    fn frame(&self, va: UserVa) -> Frame {
        let frame = self.slot(va).frame();
        must(frame, "PAGE: an entry for a page that isn't there")
    }
    /// Before any page of the mapping may be run.
    fn publish_code(&self, start: UserVa, mapping: &Mapping<S>) {
        if wrong!(CodeNotPublished) {
            return;
        }
        let mut turns = Turns::of(start, mapping);
        while let Some(turn) = turns.next(self) {
            for va in each_page(turn) {
                self.slot(va).frame().map_or((), S::A::publish_code)
            }
        }
    }
    /// Our pages are those of `new` too from now on, which has only blocks for them yet. Nobody may write to any of
    /// them any more, and every CPU knows.
    ///
    /// It goes over places and not over addresses, because the last block has a place behind the user half.
    fn share(&mut self, me: &Current<'_, S>, new: &mut Front<S>) -> Result<(), Killed> {
        let mut next = BlockNr(0);
        while let Some(nr) = self.block_from(next) {
            let ours = must(self.blocks.get_mut(&nr), NO_SLOT);
            let theirs = must(new.blocks.get_mut(&nr), "PAGE: a child lacks a block");
            let ours = ours.slots_mut().chunks_mut(AT_ONCE);
            for (ours, theirs) in ours.zip(theirs.slots_mut().chunks_mut(AT_ONCE)) {
                goes_on(me)?;
                for (page, place) in ours.iter_mut().zip(theirs) {
                    *place = page.share()
                }
            }
            if wrong!(AForkWalksAddresses) {
                let (start, pages) = (nr.start(), Pages(SLOTS));
                each_page(VaRange { start, pages }).for_each(drop)
            }
            next = nr.next();
            if wrong!(AChildMissesABlock) {
                next = next.next()
            }
        }
        Ok(())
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
        Space::with_notes(at, None)
    }
    fn with_notes<H: MaySleep>(
        at: &mut At<'_, H>,
        notes: Notes,
    ) -> Result<Ref<Space<S>>, NoMemory> {
        let memory = S::memory();
        let table = memory.frames.take(at)?;
        // SAFETY: it's zeroed and new, and the space keeps it for as long as the root.
        let root = unsafe { S::A::new_root(table.frame()) };
        // The kernel's half is new.
        S::A::publish_entries();
        let space = Space {
            change: Mutex::new(notes),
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
    /// This CPU has no user addresses now, so no program's flush needs to interrupt it.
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
    /// Lends what is mapped here to `f`, which may look and change. Nobody else changes any of it meanwhile, and no fork comes
    /// in between. But a thread that only touches a page has to wait no longer than for one piece of what `f` does.
    ///
    /// It waits for whoever is at it now, however long that takes. So a kill ends the wait.
    pub fn change<H: MayWaitForever, R, E: From<Killed>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        f: impl FnOnce(&mut Mappings<'_, S>, &mut At<'_, ChangeL>) -> Result<R, E>,
    ) -> Result<R, E> {
        let done = self.change.with(at, me, Until::default(), |notes, at| {
            f(&mut Mappings { space: self, notes }, at)
        });
        match done {
            Ok(done) => done,
            Err(Ended::Killed(why)) => Err(why.into()),
            Err(Ended::Attention(_) | Ended::TimedOut) => stop("only a kill ends this wait"),
        }
    }
    /// Makes entries for a mapping that has none. Only those pages get one that are there and have a page table.
    fn show(
        &self,
        at: &mut At<'_, LayoutL>,
        front: &Front<S>,
        start: UserVa,
        mapping: &Mapping<S>,
        rights: Rights,
    ) {
        if rights.execute && !wrong!(ShownCodeNotPublished) {
            front.publish_code(start, mapping)
        }
        let mut turns = Turns::of(start, mapping);
        while let Some(turn) = turns.next(front) {
            self.tables.with(at, |tables, _| {
                for va in each_page(turn) {
                    let page = front.slot(va);
                    if page.frame().is_some() {
                        tables.fill(va, page, rights, None)
                    }
                }
                tables.publish()
            })
        }
    }
    /// Goes over `range` from its lowest page on, a [`piece`](Layout::piece) at a time. In between it lets go of the list. So
    /// whoever only touches a page waits for one piece at most, and a kill ends it within one. What is done then stays so.
    ///
    /// All the memory that it needs comes before anything changes. So without memory nothing has changed.
    fn go_over(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
        mut to: Becomes<'_, S>,
    ) -> Result<(), MapError> {
        let range = whole(range.start, range.pages).ok_or(MapError::Refused)?;
        if wrong!(MapTakesOutFirst) && matches!(to, Becomes::New(_)) {
            self.go_over(at, me, range, Becomes::Free)?
        }
        let mut old = Shootdown::new(self);
        let done = self.go_on(at, me, range, &mut to, &mut old);
        // Also if it stopped before the end.
        if !wrong!(ShootdownIsDropped) {
            old.release(at)
        }
        done
    }
    fn go_on(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
        to: &mut Becomes<'_, S>,
        old: &mut Shootdown<'_, S>,
    ) -> Result<(), MapError> {
        let (mut left, mut rooms) = (Some(range), None);
        while let Some(range) = left {
            if !wrong!(AChangeIsDeaf) {
                me.word().alive()?
            }
            left = self.layout.write(at, me, |layout, at| {
                let left = self.go_over_piece(at, layout, range, to, &mut rooms, old);
                #[cfg(carrick_planted)]
                if wrong!(NobodyComesInBetween) {
                    let mut left = left?;
                    while let Some(range) = left {
                        left = self.go_over_piece(at, layout, range, to, &mut rooms, old)?
                    }
                    return Ok(None);
                }
                left
            })?
        }
        Ok(())
    }
    /// The first piece of `range`. Returns what is behind it.
    ///
    /// If pages go, every CPU knows when it returns, because a page table may be needed again as soon as the list is let go. Of
    /// a right they hear only at the end, once for all pieces. Until then it's as if the change was still to come, and
    /// whoever wants to use the new right already looks at the list (DESIGN.md D7).
    fn go_over_piece(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        range: VaRange,
        to: &mut Becomes<'_, S>,
        rooms: &mut Option<Rooms<S>>,
        old: &mut Shootdown<'_, S>,
    ) -> Result<Option<VaRange>, MapError> {
        let piece = layout.piece(range, to);
        let left = behind(range, piece.pages);
        let rooms = match rooms {
            Some(rooms) => rooms,
            None => rooms.insert(Rooms::new(at, layout.lacks(range, piece, to))?),
        };
        // Where it stops, if it can't go on.
        let mut stops = None;
        match to {
            Becomes::Free => {
                self.take_out(at, layout, piece, rooms, old);
                if !wrong!(BlocksStay) {
                    self.give_back(at, layout, piece, old)
                }
            }
            Becomes::New(new) => {
                self.take_out(at, layout, piece, rooms, old);
                let this = new.cut(Pages(0), piece.pages);
                *new = new.cut(piece.pages, left.map_or(Pages(0), |left| left.pages));
                layout.put(rooms, piece.start, this)
            }
            Becomes::Other(asked) => {
                let mut next = Some(piece);
                while let Some(piece) = next {
                    let start = piece.start;
                    let Some(new) = asked.about(layout, VaRange::up_to(start, range.end())) else {
                        stops = Some(start.get());
                        break;
                    };
                    let taken = layout.take_from(piece, rooms);
                    let (_, mut mapping) = must(taken, "its first page is mapped");
                    self.change_rights(at, &layout.front, start, &mapping, new.rights, old);
                    (mapping.rights, mapping.mark) = (new.rights, new.mark);
                    next = behind(piece, mapping.pages);
                    layout.put(rooms, start, mapping)
                }
            }
        }
        // Not between two pieces: a new mapping would become one there with what it takes the place of.
        if stops.is_some() || left.is_none() || wrong!(EachPieceJoins) {
            layout.join(stops.unwrap_or(piece.end()), rooms)
        }
        let flushes = match to {
            Becomes::Free | Becomes::New(_) => !wrong!(ShootdownIsDropped),
            Becomes::Other(_) => wrong!(EachPieceFlushes),
        };
        if flushes {
            old.release(at)
        }
        match stops {
            Some(_) => Err(MapError::Refused),
            None => Ok(left),
        }
    }
    /// All that is in `range` goes.
    fn take_out(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        range: VaRange,
        rooms: &mut Rooms<S>,
        old: &mut Shootdown<'_, S>,
    ) {
        while let Some((start, mapping)) = layout.take_from(range, rooms) {
            let mut turns = Turns::of(start, &mapping);
            while let Some(turn) = turns.next(&layout.front) {
                self.tables.with(at, |tables, _| {
                    for va in each_page(turn) {
                        tables.change(va, layout.front.slot(va), None, old);
                        if !wrong!(HeapKeepsOldBytes) {
                            layout.front.replace(va, PageSlot::empty(), old)
                        }
                    }
                })
            }
        }
    }
    /// The blocks of `range` go if no mapping reaches into them any more, and with them the page tables that nobody needs
    /// then.
    fn give_back(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        range: VaRange,
        old: &mut Shootdown<'_, S>,
    ) {
        let mut next = BlockNr::of(range.start);
        while let Some(nr) = layout.front.block_from(next) {
            if nr.start().get() >= range.end() {
                break;
            }
            next = nr.next();
            if layout.first_in(nr.range()).is_some() && !wrong!(ABlockGoesWithItsFirstMapping) {
                continue;
            }
            let tables = layout.front.remove(nr);
            if !old.takes(tables) {
                old.release(at)
            }
            self.tables
                .with(at, |all, _| all.remove(nr.start(), tables, old))
        }
    }
    /// From the rights that a mapping has to others.
    fn change_rights(
        &self,
        at: &mut At<'_, LayoutL>,
        front: &Front<S>,
        start: UserVa,
        mapping: &Mapping<S>,
        to: Option<Rights>,
        out: &mut Shootdown<'_, S>,
    ) {
        match (mapping.rights, to) {
            (None, Some(rights)) => self.show(at, front, start, mapping, rights),
            (old, _) => {
                let runs = |rights: Option<Rights>| rights.is_some_and(|r| r.execute);
                if runs(to) && !runs(old) {
                    front.publish_code(start, mapping)
                }
                let mut turns = Turns::of(start, mapping);
                while let Some(turn) = turns.next(front) {
                    self.change_turn(at, front, turn, to, out)
                }
            }
        }
    }
    fn change_turn(
        &self,
        at: &mut At<'_, LayoutL>,
        front: &Front<S>,
        turn: VaRange,
        to: Option<Rights>,
        out: &mut Shootdown<'_, S>,
    ) {
        self.tables.with(at, |tables, _| {
            for va in each_page(turn) {
                tables.change(va, front.slot(va), to, out)
            }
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
        if wrong!(ForksGoTogether) {
            return self.copy(at, me, None);
        }
        self.change(at, me, |ours, at| self.copy(at, me, *ours.notes))
    }
    fn copy<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        notes: Notes,
    ) -> Result<Ref<Space<S>>, NoFork> {
        let notes = notes.filter(|_| !wrong!(ACopyHasNoNotes));
        let new = Space::with_notes(at, notes)?;
        #[cfg(carrick_planted)]
        if wrong!(AForkFlushesAlone) || wrong!(ForksGoTogether) {
            let theirs = self.share_in_two_holds(at, me)?;
            new.layout.write(at, me, |layout, _| *layout = theirs);
            return Ok(new);
        }
        // Alone, until every CPU has flushed. A second fork would find nothing to flush, and share pages that a CPU may
        // still write to. And whoever touched a new page in between would bring a block that the child hasn't got.
        let theirs = self
            .layout
            .write(at, me, |layout, at| self.share_all(at, me, layout))?;
        // Nobody else has it yet.
        new.layout.write(at, me, |layout, _| *layout = theirs);
        Ok(new)
    }
    /// As [`share_all`](Space::share_all), but the list is let go while the CPUs flush.
    #[cfg(carrick_planted)]
    fn share_in_two_holds<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
    ) -> Result<Layout<S>, NoFork> {
        let mut old = Shootdown::new(self);
        let mut theirs = self.layout.write(at, me, |layout, at| {
            let theirs = layout.like_this(at, me)?;
            self.freeze(at, me, layout, &mut old)?;
            Ok::<_, NoFork>(theirs)
        })?;
        old.release(at);
        (self.layout).write(at, me, |layout, _| {
            layout.front.share(me, &mut theirs.front)
        })?;
        Ok(theirs)
    }
    /// The mappings for a new space, which has all our pages too.
    fn share_all(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &mut Layout<S>,
    ) -> Result<Layout<S>, NoFork> {
        let mut old = Shootdown::new(self);
        if wrong!(ForkLowersFirst) {
            let all = self.freeze(at, me, layout, &mut old);
            old.release(at);
            all?
        }
        let mut theirs = layout.like_this(at, me)?;
        let all = self.freeze(at, me, layout, &mut old);
        if wrong!(ForkDoesntFlush) {
            old.pretend()
        } else {
            old.release(at)
        }
        // Only now, because every CPU has to know of the entries that did change.
        all?;
        if !wrong!(ChildGetsEmptyPages) {
            layout.front.share(me, &mut theirs.front)?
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
            let mut turns = Turns::of(start, mapping);
            while let Some(turn) = turns.next(&layout.front) {
                goes_on(me)?;
                self.tables.with(at, |tables, _| {
                    for va in each_page(turn) {
                        let now = tables.look(va).ok().flatten();
                        let writes = now.is_some_and(|now| now.write);
                        let shared = layout.front.slot(va).is_shared();
                        check(
                            !(writes && shared),
                            "PAGE: a shared page may still be written",
                        )
                    }
                })
            }
        }
        Ok(())
    }
    /// Nobody may write to any page that a child gets a copy of, once `old` is released. It has to be, also after a kill.
    fn freeze(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &Layout<S>,
        old: &mut Shootdown<'_, S>,
    ) -> Result<(), Killed> {
        for (start, mapping) in layout.each() {
            if mapping.what.is_shared() && !wrong!(AForkTakesWriteAway) {
                continue;
            }
            let to = mapping.rights.map(|rights| Rights {
                write: false,
                ..rights
            });
            let mut turns = Turns::of(start, mapping);
            while let Some(turn) = turns.next(&layout.front) {
                goes_on(me)?;
                self.change_turn(at, &layout.front, turn, to, old)
            }
        }
        Ok(())
    }
    /// After a CPU has refused this access: makes it possible, or says why it can't be.
    pub fn resolve<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
    ) -> Result<(), TouchError> {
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
    ) -> Result<R, TouchError> {
        let mut has = Supplies::none();
        if wrong!(AFrameJustInCase) {
            has.page = Some(S::memory().frames.take(at)?)
        }
        #[cfg(carrick_planted)]
        if wrong!(TheBytesComeTooLate) && !self.is_active() {
            return self.with_page_of_before(at, me, va, access, f);
        }
        loop {
            if wrong!(BreaksBesideAnother) && matches!(access, Access::Write) {
                // It has its frame before the first look. Otherwise it would have to wait for the list alone to hear that it
                // needs one, and would come back when the other's copy is there.
                let new = S::memory().frames.take(at)?;
                self.layout.read(at, me, |layout, _| {
                    if let Found::Shared(old) = layout.front.find(va) {
                        copy_page(Copied::all_of(old), &new)
                    }
                });
                has.page = Some(new)
            }
            let done = self.layout.write(at, me, |layout, at| {
                let frame = self.repair(at, layout, va, access, &mut has)?;
                // SAFETY: a page that the space keeps as long as the list is held, and all its uses are atomic, or a program's.
                // Or an image's page, which is there for as long as the machine. Nobody writes to that one: for a write,
                // `repair` has put a copy there.
                Ok(f(&unsafe { Racy::new(S::A::window(frame), PAGE) }))
            });
            match done {
                Ok(done) => return Ok(done),
                Err(NotYet::Never(why)) => return Err(why),
                Err(NotYet::Lacks(needs)) => {
                    let took = has.take(at, needs);
                    took.inspect_err(|NoMemory| S::notes(Noted::NoPage))?
                }
            }
        }
    }
    /// As [`with_page`](Space::with_page), but the list is let go before `f`. Somebody takes the page out as soon as they
    /// can, and `f` comes when its frame is free.
    #[cfg(carrick_planted)]
    fn with_page_of_before<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
        f: impl Fn(&Racy<'_>) -> R,
    ) -> Result<R, TouchError> {
        let mut has = Supplies::none();
        let frame = loop {
            let found = self.layout.write(at, me, |layout, at| {
                self.repair(at, layout, va, access, &mut has)
            });
            match found {
                Ok(frame) => break frame,
                Err(NotYet::Never(why)) => return Err(why),
                Err(NotYet::Lacks(needs)) => has.take(at, needs)?,
            }
        };
        while !S::memory().frames.is_free(frame) {
            core::hint::spin_loop()
        }
        // SAFETY: none. That's the mistake.
        Ok(f(&unsafe { Racy::new(S::A::window(frame), PAGE) }))
    }
    /// Which frame it is. If it fails, nothing has changed.
    fn repair(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        va: UserVa,
        access: Access,
        has: &mut Supplies<S>,
    ) -> Result<Frame, NotYet> {
        const NO: NotYet = NotYet::Never(TouchError::Fault);
        let (start, mapping) = layout.at(va).ok_or(NO)?;
        let rights = mapping.rights.filter(|rights| may(*rights, access));
        let rights = rights.ok_or(NO)?;
        let pages = mapping.pages;
        let n = index((va.get() - start.get()) / PAGE as u64);
        let page = page_of(VaRange { start, pages }, n);
        let there = self.tables.with(at, |tables, _| tables.look(page));
        let trusts = wrong!(ATouchLooksOnce) && has.page.is_some();
        if !trusts && there.is_ok_and(|now| now.is_some_and(|now| may(now, access))) {
            // Somebody else has repaired it, or this CPU refused by what it still knew. A program that comes back
            // to it looks again (DESIGN.md D7).
            if wrong!(StaleRefusalIsAFault) {
                return Err(NO);
            }
            return Ok(layout.front.frame(page));
        }
        let mut found = layout.front.find(page);
        if trusts && !matches!(found, Found::NoBlock) {
            found = Found::Nothing
        }
        let writes = matches!(access, Access::Write);
        let mut needs = Needs {
            page: false,
            block: matches!(found, Found::NoBlock),
            their_block: false,
            tables: there.err().unwrap_or(Missing(0)),
        };
        let does = match &found {
            Found::Own => Does::Keep,
            Found::Shared(old) if writes => Does::Fill(Some(Copied::all_of(*old))),
            Found::Shared(_) => Does::Keep,
            Found::NoBlock | Found::Nothing => {
                mapping.begins_with(at, Pages(n), access, &needs, has)?
            }
        };
        needs.page = matches!(does, Does::Fill(_));
        if !has.enough(&needs) {
            if wrong!(BreakTakesOutFirst) && !needs.block {
                self.replace(at, &mut layout.front, page, None, None, has)
            }
            return Err(NotYet::Lacks(needs));
        }
        // Nothing can fail from here on.
        let was_touched = mapping.is_touched;
        if !was_touched && !wrong!(ATouchLeavesNoTrace) {
            let mapping = layout.mappings.get_mut(&start);
            must(mapping, "it was there just now").is_touched = true
        }
        if let Some(block) = has.block.take_if(|_| needs.block) {
            layout.front.add(BlockNr::of(page), block)
        }
        // Before any entry says that it may run.
        let forgets = match &does {
            Does::Keep => false,
            Does::Show(_) => wrong!(ImageCodeNotPublished),
            Does::Fill(Some(_)) => wrong!(CopiedCodeNotPublished),
            Does::Fill(None) => wrong!(ZerosNotPublished),
        };
        let is_an_images = matches!(does, Does::Show(PageRef::Image(_)));
        let new = match does {
            Does::Keep => None,
            Does::Show(its) => Some(its),
            Does::Fill(old) => {
                let new = must(has.page.take(), "it has all that it needs");
                if let Some(old) = old
                    && !wrong!(BreaksBesideAnother)
                {
                    copy_page(old, &new)
                }
                Some(PageRef::Ram(new))
            }
        };
        if matches!(found, Found::Shared(_)) && writes && wrong!(ACopyKeepsTheOldPage) {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            mem::forget(layout.front.slot_mut(page).share());
        }
        if let Some(new) = &new
            && rights.execute
            && !forgets
        {
            S::A::publish_code(new.frame())
        }
        self.replace(at, &mut layout.front, page, new, Some(rights), has);
        if is_an_images {
            self.bring_neighbours(at, layout, page, rights)
        }
        Ok(layout.front.frame(page))
    }
    /// Somebody reads a page of an image for the first time. The pages around it come too, as far as they are the same mapping's
    /// and the file's, and their places are empty.
    ///
    /// It takes no memory: they have their block and their page table together with that page. And nobody flushes, because no CPU
    /// remembers that there was nothing. Whoever writes brings only that one page: the first write to a page that is there
    /// already is a flush.
    fn bring_neighbours(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        page: UserVa,
        rights: Rights,
    ) {
        let many = S::pages_at_once();
        check(
            many.0.is_power_of_two() && many.0 <= SLOTS,
            "neighbours have one page table",
        );
        let Some((start, mapping)) = layout.mappings.up_to(&page) else {
            return;
        };
        let around = page.get() & !(many.bytes() - 1);
        let end = around + many.bytes();
        let end = if wrong!(NeighboursGoTooFar) {
            end
        } else {
            end.min(end_of(*start, mapping.pages))
        };
        let first = UserVa::new(around).map_or(*start, |around| around.max(*start));
        for va in each_page(VaRange::up_to(first, end)) {
            let is_free = matches!(layout.front.find(va), Found::Nothing);
            if va == page || !is_free && !wrong!(NeighboursCoverAnOwnPage) {
                continue;
            }
            let before = Pages(index((va.get() - start.get()) / PAGE as u64));
            let its = match mapping.what.below(before) {
                Below::Image(its) => its,
                Below::Damaged(its) if wrong!(ANeighbourIsShownWhole) => its.from,
                Below::Damaged(_) | Below::Nothing | Below::Zeros | Below::Everybodys(_) => {
                    continue;
                }
            };
            if rights.execute && !wrong!(ANeighboursCodeNotPublished) {
                S::A::publish_code(its)
            }
            *layout.front.slot_mut(va) = PageSlot::new(PageRef::Image(its));
            self.tables.with(at, |tables, _| {
                tables.fill(va, layout.front.slot(va), rights, None);
                tables.publish()
            })
        }
    }
    /// Gives the page a new entry with these rights. If there is a `new` one, that takes its place.
    ///
    /// The old entry out, a flush, and only then the new one: no two CPUs may have different pages here (Arm DDI
    /// 0487N.a, D8.17.2, R_WHZWS). A page that nobody has touched has no old entry, and then nobody flushes.
    fn replace(
        &self,
        at: &mut At<'_, LayoutL>,
        front: &mut Front<S>,
        va: UserVa,
        new: Option<PageRef<S>>,
        to: Option<Rights>,
        has: &mut Supplies<S>,
    ) {
        let mut old = Shootdown::new(self);
        let forgets = match new {
            Some(_) if wrong!(AnImagesPageIsRemembered) => front.slot(va).counted().is_none(),
            Some(_) => wrong!(BreakDoesntFlush),
            None => wrong!(RaisedRightDoesntFlush),
        };
        self.tables.with(at, |tables, _| {
            tables.change(va, front.slot(va), None, &mut old)
        });
        if let Some(new) = new {
            front.replace(va, PageSlot::new(new), &mut old)
        }
        if forgets {
            old.pretend()
        } else {
            old.release(at)
        }
        let Some(rights) = to else { return };
        self.tables.with(at, |tables, _| {
            tables.fill(va, front.slot(va), rights, Some(&mut has.tables));
            tables.publish()
        })
    }
}

/// What becomes of a page's place in the set.
enum Does<S: Sys> {
    /// It stays. Only its entry is missing, or doesn't allow enough.
    Keep,
    /// The object's own page goes there, and it takes no memory of the space's.
    Show(PageRef<S>),
    /// A page of the space's own goes there: a copy of this, or zeros.
    Fill(Option<Copied>),
}
/// What it takes to make a page usable, besides what is there.
#[derive(Clone, Copy)]
struct Needs {
    /// The page itself, or a copy of it.
    page: bool,
    block: bool,
    /// One of the object's.
    their_block: bool,
    tables: Missing,
}
/// Memory for a repair, taken while nothing is held. What is left over goes back, and is counted.
///
/// Something is left over if somebody else was faster: a thread of the same program has repaired the page, or the only
/// other one who had it has made a copy and let go. Nobody can know that before, because each space has a lock of its own.
struct Supplies<S: Sys> {
    page: Option<Counted<S>>,
    block: Option<NewBlock<S>>,
    their_block: Option<NewBlock<S>>,
    tables: Spare<S>,
}
impl<S: Sys> Drop for Supplies<S> {
    fn drop(&mut self) {
        if wrong!(UnusedIsntCounted) {
            return;
        }
        let blocks = self.block.iter().chain(&self.their_block).count();
        for _ in 0..usize::from(self.page.is_some()) + blocks + self.tables.left() {
            S::count(Count::FrameUnused)
        }
    }
}
impl<S: Sys> Supplies<S> {
    const fn none() -> Supplies<S> {
        Supplies {
            page: None,
            block: None,
            their_block: None,
            tables: Spare::none(),
        }
    }
    fn for_everybody(&mut self) -> Brings<'_, S> {
        Brings {
            page: &mut self.page,
            block: &mut self.their_block,
        }
    }
    fn enough(&self, needs: &Needs) -> bool {
        (self.page.is_some() || !needs.page)
            && (self.block.is_some() || !needs.block)
            && (self.their_block.is_some() || !needs.their_block)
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
        if needs.their_block && self.their_block.is_none() {
            self.their_block = Some(NewBlock::take(at)?)
        }
        if !self.tables.covers(needs.tables) {
            self.tables.fill(at, needs.tables)?
        }
        Ok(())
    }
}
/// Why a page can't be used at this moment.
enum NotYet {
    /// It can, once this is there.
    Lacks(Needs),
    Never(TouchError),
}

/// Why a page can't be used at all.
#[derive(Debug)]
pub enum TouchError {
    Killed(Killed),
    /// As in [`AccessError`].
    NoMemory,
    /// Nothing is mapped there, or the mapping doesn't allow it. That's the program's own mistake.
    Fault,
    /// The mapping allows it, and what is mapped there has no such page: a file ends before it.
    PastTheEnd,
}
/// Why a copy to or from a program stopped.
#[derive(Debug)]
pub enum AccessError {
    Killed(Killed),
    /// There is no memory for a page of *this* space. If a program needed the page, it ends. If the space is a
    /// new one that nobody runs in yet, only its making fails. The type can't tell the two apart, so whoever
    /// began the access does.
    NoMemory,
    /// A page can't be used: [`TouchError::Fault`] or [`TouchError::PastTheEnd`]. `done` bytes were copied before it.
    Fault {
        /// Bare: a count of bytes.
        done: usize,
    },
}
#[derive(Debug, PartialEq, Eq)]
pub enum MapError {
    /// Not for the list of mappings. For pages nobody takes any here.
    NoMemory,
    /// The mapping can't have these rights, or part of the range isn't mapped. Or it isn't whole pages in the user half.
    Refused,
    /// In the middle of it. What is done stays so.
    Killed(Killed),
}
impl From<Killed> for MapError {
    fn from(why: Killed) -> Self {
        MapError::Killed(why)
    }
}
/// For whoever maps a program's parts where its file says.
impl From<MapError> for StartError {
    fn from(why: MapError) -> Self {
        match why {
            MapError::NoMemory => StartError::NoMemory,
            MapError::Refused => StartError::BadProgram,
            MapError::Killed(_) => StartError::Killed,
        }
    }
}
impl From<NoMemory> for TouchError {
    fn from(_: NoMemory) -> Self {
        TouchError::NoMemory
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
    /// `None` if nothing may be done there, until somebody changes that.
    pub rights: Option<Rights>,
    pub mark: Mark,
    pub what: Mapped<S>,
}
/// A mapping, or as much of it as lies in the range that somebody has asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub range: VaRange,
    pub rights: Option<Rights>,
    /// It can't have more than these. `None` if it has only addresses.
    pub most: Option<Rights>,
    pub mark: Mark,
    /// Somebody has touched a page of the mapping, here or elsewhere.
    pub is_touched: bool,
}
impl Part {
    /// Whether it can have these rights.
    pub fn can_have(&self, rights: Option<Rights>) -> bool {
        within(rights, self.most) || wrong!(ProtectGivesMore)
    }
}
fn within(rights: Option<Rights>, most: Option<Rights>) -> bool {
    rights.is_none_or(|rights| {
        most.is_some_and(|most| (most.write || !rights.write) && (most.execute || !rights.execute))
    })
}
/// What a mapping allows from now on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allowed {
    /// `None` takes away every right.
    pub rights: Option<Rights>,
    pub mark: Mark,
}
/// Asked for each mapping. `None` stops there.
type Says<'f> = dyn FnMut(&Part) -> Option<Allowed> + 'f;
/// Who says that, and what it said last.
struct Asked<'f> {
    says: &'f mut Says<'f>,
    /// Good up to this address.
    ///
    /// Bare: an address that may be just behind the user half.
    last: Option<(u64, Allowed)>,
}
impl Asked<'_> {
    /// For the first page of `range`. `None` if nothing is there, too.
    ///
    /// It asks once for each mapping, with all that the mapping has in `range`, however many pieces that is.
    fn about<S: Sys>(&mut self, layout: &Layout<S>, range: VaRange) -> Option<Allowed> {
        let last = self.last.filter(|(end, _)| range.start.get() < *end);
        if let Some((_, new)) = last.filter(|_| !wrong!(EachPieceIsAsked)) {
            return Some(new);
        }
        let part = layout.part_in(range)?;
        if part.range.start != range.start {
            return None;
        }
        let new = (self.says)(&part).filter(|new| part.can_have(new.rights))?;
        self.last = Some((part.range.end(), new));
        Some(new)
    }
}
/// What a range is to be.
enum Becomes<'f, S: Sys> {
    Free,
    /// This one, or what is left of it.
    New(Mapping<S>),
    /// It keeps its pages.
    Other(Asked<'f>),
}
/// What is mapped in a space, while nobody else changes that. [`Space::change`] lends it.
pub struct Mappings<'a, S: Sys> {
    space: &'a Space<S>,
    pub notes: &'a mut Notes,
}
impl<S: Sys> Mappings<'_, S> {
    /// The lowest mapping that has a page in `range`, as far as it lies in there.
    pub fn first_in(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Option<Part> {
        let space = self.space;
        space.layout.read(at, me, |layout, _| layout.part_in(range))
    }
    /// The highest place for so many pages with nothing in it, and nothing below [`UserVa::LOWEST`].
    pub fn gap(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        pages: Pages,
    ) -> Option<VaRange> {
        let space = self.space;
        space.layout.read(at, me, |layout, _| layout.gap(pages))
    }
    /// The lowest mapping that is like that, and all of it.
    pub fn find(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        mut like: impl FnMut(&Part) -> bool,
    ) -> Option<Part> {
        self.space.layout.read(at, me, |layout, _| {
            let mut all = layout.each().map(|(start, mapping)| mapping.part(start));
            all.find(|part| like(part))
        })
    }
    /// Whatever was in `range` is gone, and this is there. It takes addresses, and no memory for pages: each comes with its
    /// first touch. If it can't have the rights that it asks for, it's `Refused`.
    ///
    /// Only a kill can stop it in the middle. Without memory for the list, nothing has changed.
    pub fn map(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
        new: NewMapping<S>,
    ) -> Result<(), MapError> {
        let most = new.what.most();
        let rights = new.rights.filter(|_| most.is_some());
        if !within(rights, most) {
            return Err(MapError::Refused);
        }
        let new = Mapping {
            pages: range.pages,
            rights,
            mark: new.mark,
            is_touched: false,
            what: new.what,
        };
        if wrong!(AMappingPaysForItsLength) {
            for _ in 0..range.pages.0 >> 18 {
                drop(Vacant::<UserVa, Mapping<S>, S>::new(at)?)
            }
        }
        self.space.go_over(at, me, range, Becomes::New(new))
    }
    /// Whatever is mapped in `range` is gone when it returns, on every CPU too, and so is all memory that was only for that.
    /// Nothing need be there.
    ///
    /// Only a kill can stop it in the middle. Without memory nothing has changed. It needs some only if a mapping is cut, because
    /// then the list gets longer.
    pub fn unmap(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Result<(), MapError> {
        self.space.go_over(at, me, range, Becomes::Free)
    }
    /// Other rights for what is mapped in `range`. `says` hears of each mapping and has its rights, or none, if it has to stop
    /// there. What a page holds stays. When it returns, every CPU does as the new rights say.
    ///
    /// From the lowest page on. If it has to stop, or comes to a page that isn't mapped, it's `Refused`, and what came before
    /// has its new rights. Without memory nothing has changed.
    pub fn protect(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
        mut says: impl FnMut(&Part) -> Option<Allowed>,
    ) -> Result<(), MapError> {
        let asked = Asked {
            says: &mut says,
            last: None,
        };
        self.space.go_over(at, me, range, Becomes::Other(asked))
    }
}
