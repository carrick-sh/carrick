//! Address spaces.
use crate::{
    About, Counted, Map, Mapped, MemObject, NoMemory, Owners, PageNr, PageRef, Pooled, Ref,
    Singles, StillHas, Sys, TakeError, Tally, Vacant, Whose,
    counts::{self, InAList, Named, Names},
    file::{Came, Data, NoFilePage, Touches},
    frames::{Marked, Need, NotAtOnce, Nr},
    gives_soon,
    list::{List, PageSlot, SLOTS, Turn},
    object::{Below, Brings, Copied, NewBlock, NoPage, Within, Writes},
    tables::{Missing, Old, Shootdown, Spare, Tables, To},
};
use carrick_arch::{Access, Arch, Frame, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_sync::{
    At, ChangeL, Current, Drain, Ended, Hears, Killed, LayoutL, Level, MayAllocate, MaySleep,
    MayWaitForever, Mutex, RwMutex, SizeL, Top, Until, Upgrade,
};
#[cfg(carrick_planted)]
use carrick_wire::ForAPage;
use carrick_wire::{Count, Noted, Racy, StartError, check, index, must, stop, wrong};
use core::{
    iter, mem,
    ops::ControlFlow,
    ptr::{self, null},
    sync::atomic,
};

mod nearby;
mod there;
mod unused;
use nearby::Nearby;
pub use there::{AreThere, Behind};
pub(crate) use unused::{Looked, Settled};

pub struct Space<S: Sys> {
    /// Whoever changes what is mapped, or copies it, has this all the while. So nobody else changes it in between, though
    /// `layout` is let go now and then for those who only touch a page.
    change: Mutex<Notes, ChangeL, S>,
    /// The root of the page tables, which never changes. A CPU that switches to it needs no lock. It goes before them, and they are in
    /// `layout`, because they have to live as long as it does.
    root: <S::A as Arch>::Root,
    pub(crate) layout: LayoutLock<S>,
    /// Which container's programs it's for. `None` if a test has made it for nobody.
    by: Option<Ref<Tally<S>>>,
    /// Behind all that has memory.
    owners: Ref<Owners<S>>,
    nr: SpaceNr,
}
/// Tells a space from all others, as long as the machine lives. A copy of a space is another one.
///
/// It keeps nothing: the space may have ended. An address would do as long as it's there, and then the next space gets that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SpaceNr(Nr);
/// The lock on a [`Layout`], and the only way to one.
///
/// Whoever has the list goes by the page tables, and not by what a CPU remembers of them. So nobody lets go of it before every CPU has
/// heard of the entries that changed, and may find those that are new. Only a longer change may leave the first for later, and then the
/// list [says so](Layout::is_halfway). A test build looks each time.
///
/// One new entry isn't such a change: a page that only gets back its right to write ([`Tables::adds_write`]). Another CPU may still
/// refuse to write there when the list is free again. It has the same page, and its next look finds the right.
#[expect(
    clippy::disallowed_types,
    reason = "a count for a check. Whoever changes it has the list, and a shootdown can't show that"
)]
pub(crate) struct LayoutLock<S: Sys> {
    layout: RwMutex<Layout<S>, LayoutL, S>,
    counts: counts::OfASpace,
    /// So many [`Shootdown`]s have changes that not every CPU has heard of. Only a test build counts them. The kernel that ships has
    /// the field too, and never uses it.
    unheard: atomic::AtomicUsize,
}
impl<S: Sys> LayoutLock<S> {
    fn new(tables: Tables<S>) -> LayoutLock<S> {
        LayoutLock {
            layout: RwMutex::new(Layout::new(tables)),
            counts: counts::OfASpace::new(),
            unheard: 0.into(),
        }
    }
    fn read_or_write<H: MaySleep, C, R, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        ctx: &mut C,
        read: impl FnOnce(&Layout<S>, &mut At<'_, LayoutL>, &mut C) -> Result<R, E>,
        write: impl FnOnce(&mut Layout<S>, &mut At<'_, LayoutL>, &mut C, Upgrade<E>) -> R,
    ) -> R {
        self.layout
            .read_or_write(at, me, ctx, read, |layout, at, ctx, how| {
                let done = write(layout, at, ctx, how);
                if cfg!(debug_assertions) && !lets_go_too_early() {
                    check(
                        self.unheard.load(atomic::Ordering::Relaxed) == 0 || layout.is_halfway(),
                        "PAGE: the list is let go, and a CPU may still use an old entry",
                    )
                }
                layout.tables.are_published();
                layout.tells(&self.counts);
                done
            })
    }
    pub(crate) fn counts(&self) -> &counts::OfASpace {
        &self.counts
    }
    fn try_read<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&Layout<S>, &mut At<'_, LayoutL>) -> R,
    ) -> Option<R> {
        self.layout.try_read(at, f)
    }
    fn read<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        f: impl FnOnce(&Layout<S>, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        self.layout.read(at, me, f)
    }
    fn write<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        f: impl FnOnce(&mut Layout<S>, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        self.layout.write(at, me, |layout, at| {
            let done = f(layout, at);
            if cfg!(debug_assertions) && !lets_go_too_early() {
                check(
                    self.unheard.load(atomic::Ordering::Relaxed) == 0 || layout.is_halfway(),
                    "PAGE: the list is let go, and a CPU may still use an old entry",
                )
            }
            layout.tables.are_published();
            layout.tells(&self.counts);
            done
        })
    }
    /// A shootdown has its first change.
    pub(crate) fn has_changed(&self) {
        if cfg!(debug_assertions) {
            self.unheard.fetch_add(1, atomic::Ordering::Relaxed);
        }
    }
    /// Every CPU has heard of all that one has.
    pub(crate) fn is_heard(&self) {
        if cfg!(debug_assertions) {
            self.unheard.fetch_sub(1, atomic::Ordering::Relaxed);
        }
    }
}
/// These mistakes let go of the list too early, and a test has to notice by what a program sees. So nobody looks before that.
fn lets_go_too_early() -> bool {
    let all = [
        wrong!(AChangeFlushesLater),
        wrong!(AFailedChangeFlushesLater),
        wrong!(AForkFlushesAlone),
        wrong!(ForksGoTogether),
        wrong!(ShootdownIsDropped),
    ];
    all.contains(&true)
}
/// What is mapped where, the pages there, and their entries in the page tables. No two mappings overlap.
///
/// **Every change that removes, narrows, or replaces an entry holds this alone** (`LayoutLock::write`).
/// Only a first touch of an empty slot in an already-private, already-open block with its leaf table present
/// may claim the slot atomically and write `Absent -> Page` under `LayoutLock::read` (`Tables::fill_one_shared`).
/// The CPUs read the tables at any time, and need no lock.
struct Layout<S: Sys> {
    mappings: AllMapped<S>,
    front: Front<S>,
    /// They go after the pages that they name.
    tables: Tables<S>,
    /// Whoever has `change` is moving this. So whoever touches a page there waits for that lock.
    moves: Option<Moves>,
    /// Somebody changes rights in several pieces, and has let go of the list in between. Some entries here allow more already than a
    /// CPU remembers, and nobody flushes before the last piece. So whoever is refused what an entry allows waits until then: see
    /// [`with_page`](Space::with_page).
    is_ahead: bool,
    /// A fork has begun and isn't over, though it lets go of the list now and then. Until then its child gets all that a CPU can
    /// still write, and nothing here may change. So whoever needs a change waits in the same way.
    is_forking: bool,
}
/// Which phase of [`Space::relocate`] is active while `layout.moves` is `Some`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MoveStage {
    /// Clearing `moves.to` (`go_over(Becomes::Empty)`) and allocating mapping rooms; no destination block is prepared yet.
    Clearing,
    /// Preparing destination blocks in `moves.to` (`make_step_ready`); no page has moved yet, and prepared empty blocks in `moves.to` must stay.
    Preparing,
    /// Pages are moving into `moves.to` (`move_pages`) before `arrive` records the new mapping.
    Moving,
}
/// A mapping goes from one place to another, which may be longer. The two don't overlap.
///
/// Its pages go a block at a time, and only then do the list of mappings and everybody else hear of it. In between a touch at
/// either place would find a page missing that is only somewhere else.
#[derive(Clone, Copy)]
struct Moves {
    from: VaRange,
    to: VaRange,
    stage: MoveStage,
}
/// The pages that go in one hold of the list. They are in one block, and come into one.
struct Step {
    from: VaRange,
    to: VaRange,
    /// What comes after them.
    left: Option<VaRange>,
}
impl Moves {
    /// `None` if there is no such move.
    fn new(from: VaRange, to: VaRange) -> Option<Moves> {
        let [from, to] = [from, to].map(|range| whole(range.start, range.pages));
        let (from, to) = from.zip(to)?;
        let apart = from.end() <= to.start.get() || to.end() <= from.start.get();
        (apart && from.pages <= to.pages).then_some(Moves {
            from,
            to,
            stage: MoveStage::Clearing,
        })
    }
    /// Whether pages may already sit in `self.to` before `arrive` records the new mapping.
    fn is_moving(&self) -> bool {
        self.stage == MoveStage::Moving
    }
    /// Whether an empty block at `nr` must stay because `make_ready` or `move_pages` needs it for `self.to`.
    fn keeps_empty(&self, nr: BlockNr) -> bool {
        self.stage != MoveStage::Clearing
            && self.comes_to(nr)
            && !wrong!(ALookDropsAMovesTargetBlock)
    }
    fn has(&self, va: UserVa) -> bool {
        let is_in = |range: &VaRange| range.start <= va && va.get() < range.end();
        [self.from, self.to].iter().any(is_in)
    }
    /// The first of what is `left` to move. `None` if nobody has touched any of that.
    fn step<S: Sys>(&self, left: VaRange, front: &Front<S>) -> Option<Step> {
        let first = Turns(Some(left), SLOTS).next(front)?;
        let before = (first.start.get() - self.from.start.get()) / PAGE as u64;
        let to = page_of(self.to, index(before));
        let pages = Pages(first.pages.0.min(SLOTS - place(to)));
        Some(Step {
            from: VaRange { pages, ..first },
            to: VaRange { start: to, pages },
            left: behind(VaRange::up_to(first.start, left.end()), pages),
        })
    }
    /// Whether some of the pages come into this block.
    fn comes_to(&self, nr: BlockNr) -> bool {
        let [first, last] = [0, self.to.pages.0 - 1].map(|n| BlockNr::of(page_of(self.to, n)));
        (first..=last).contains(&nr)
    }
    /// What is left behind the blocks that go as they are, if `left` begins with some.
    fn behind_whole_blocks(&self, left: VaRange) -> Option<VaRange> {
        let is_even = place(self.from.start) == place(self.to.start)
            && place(left.start) == 0
            && !wrong!(AnEvenMoveGoesPageByPage);
        let whole = if is_even { left.pages.0 / SLOTS } else { 0 };
        behind(left, Pages(whole * SLOTS))
    }
}
impl Step {
    /// All of a block, for the same places in another one. So that gets its list, which takes no memory, and nobody looks at a
    /// single page. It doesn't matter who else has the list.
    fn is_whole(&self) -> bool {
        self.from.pages == Pages(SLOTS) && !wrong!(AnEvenMoveGoesPageByPage)
    }
}
/// Three addresses that a personality keeps with what is mapped, such as where a program's heap begins and ends. They mean
/// nothing here. A copy of the space has the same.
pub type Notes = Option<[UserVa; 3]>;
/// What a personality keeps with a mapping. It means nothing here, but two mappings with different ones never become one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mark(pub u8);
type Room<S> = Vacant<UserVa, Mapping<S>, S, Gaps>;
/// Which pages of its own it has is in the [`Front`], by their addresses. So any part of a mapping is one like it.
///
/// With its place in the tree it takes all of a piece of 128 bytes. One more word, and each mapping of each program would take 256.
pub(crate) struct Mapping<S: Sys> {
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
impl<S: Sys> Drop for Mapping<S> {
    /// No CPU uses any of its entries: see [`Space::take_out`].
    fn drop(&mut self) {
        if let Some((file, _)) = self.what.file() {
            file.isnt_mapped()
        }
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
        .counted()
    }
    /// It shows a part of what another one shows, and that one is still there.
    fn counted(self) -> Mapping<S> {
        if let Some((file, _)) = self.what.file() {
            file.is_mapped_again()
        }
        self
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
            shows: self.what.shows(),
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
        let below = self.what.below(before);
        has.from = match &below {
            Below::Image(its) => Some(*its),
            Below::Damaged(its) => Some(its.from),
            Below::Zeros | Below::Everybodys(_) | Below::Files(..) | Below::Nothing => None,
        };
        Ok(match below {
            Below::Zeros => Does::Fill(None),
            Below::Image(old) if copies => Does::Fill(Some(Copied::all_of(old))),
            Below::Image(its) => Does::Show(PageRef::Image(its)),
            Below::Damaged(its) => Does::Fill(Some(its)),
            Below::Nothing if wrong!(PastTheEndIsZeros) => Does::Fill(None),
            #[cfg(carrick_planted)]
            Below::Nothing if needs.object_page && !has.object_page => {
                return Err(NotYet::Lacks(Needs::only_object_page()));
            }
            Below::Nothing => return Err(NotYet::Never(TouchError::PastTheEnd)),
            // Everything else has to be there before. A page that comes to the object stays, also if whoever brought it finds no memory
            // for its place then.
            Below::Everybodys(_) | Below::Files(..)
                if !has.enough(needs) && !wrong!(ItComesWithoutAPlace) =>
            {
                return Err(NotYet::Lacks(*needs));
            }
            Below::Files(file, nr) => {
                let touches = match access {
                    Access::Read | Access::Execute => Touches::Reads,
                    Access::Write if self.what.has_copies() => Touches::Copies,
                    Access::Write => Touches::Writes,
                };
                let page = file.touch(at, nr, touches, has.for_everybody());
                let (frame, came) = page.map_err(|why| match why {
                    NoFilePage::PastTheEnd => NotYet::Never(TouchError::PastTheEnd),
                    NoFilePage::NoRoom => NotYet::Never(TouchError::NoRoom),
                    NoFilePage::Lacks { page, block } => NotYet::Lacks(Needs {
                        pages: Pages(usize::from(page)),
                        their_block: block,
                        ..*needs
                    }),
                })?;
                if copies && self.what.has_copies() && !wrong!(ACopyIsNeverMade) {
                    // No cut takes that page away before it has been here, and that waits for the list.
                    return Ok(Does::Fill(Some(Copied::of_a_file(frame))));
                }
                Does::Enter(frame, came)
            }
            Below::Everybodys(its) => {
                let page = its.get(at, has.for_everybody()).map_err(|why| match why {
                    NoPage::Lacks { page, block } => NotYet::Lacks(Needs {
                        pages: Pages(usize::from(page)),
                        their_block: block,
                        ..*needs
                    }),
                    NoPage::NoMemory => NotYet::has_enough_owners::<S>(NoMemory),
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

/// So many entries change in one go.
pub(crate) const AT_ONCE: usize = 64;

/// The first touch of new memory brings at most so many pages ([`Layout::new_pages`]). A power of two, and 1 would bring only the one
/// that somebody needs.
const NEW_AT_ONCE: usize = 64;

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
fn one_page(va: UserVa) -> VaRange {
    VaRange {
        start: va,
        pages: Pages(1),
    }
}
/// The pages of a range in turns, each short enough for one hold of the lock. What lies in a block that nobody has
/// touched is left out, so a mapping costs what is used of it, however long it is.
struct Turns(
    Option<VaRange>,
    /// Bare: a count of pages, the most in one turn.
    usize,
);
impl Turns {
    /// None at all if the mapping has only addresses.
    fn of<S: Sys>(start: UserVa, mapping: &Mapping<S>) -> Turns {
        let pages = mapping.pages;
        let all = match mapping.what {
            Mapped::Reserved => None,
            Mapped::Private(_) | Mapped::Shared(_) => Some(VaRange { start, pages }),
        };
        Turns(all, AT_ONCE)
    }
    fn next<S: Sys>(&mut self, front: &Front<S>) -> Option<VaRange> {
        let left = self.0?;
        let block = front.block_from(BlockNr::of(left.start))?;
        let untouched = block.start().get().saturating_sub(left.start.get()) / PAGE as u64;
        let left = behind(left, Pages(index(untouched)))?;
        let in_block = SLOTS - place(left.start);
        let pages = Pages(left.pages.0.min(in_block).min(self.1));
        self.0 = behind(left, pages);
        Some(VaRange { pages, ..left })
    }
}

/// So many steps of a fork go in one hold of the list, which takes less than 100 µs.
const IN_ONE_PIECE: usize = 64;
/// How many pages a long change has done since the others last had a turn. It gives way after 512 of them (core.md, 4), which take less
/// than 100 µs, and not after each piece. Whoever gets the CPU may keep it for a while. So the usual change of a few MiB gives it away
/// no more than a few times.
struct Since(Pages);
impl Since {
    /// `left` is still to come of what was `range` before this piece.
    fn comes_to<S: Sys>(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
        left: Option<VaRange>,
    ) {
        if let Some(left) = left {
            let done = range.pages.0.saturating_sub(left.pages.0);
            self.goes_on(at, me, Pages(done))
        }
    }
    /// One more piece is done, and there is more to come.
    fn goes_on<S: Sys>(&mut self, at: &mut At<'_, ChangeL>, me: &Current<'_, S>, more: Pages) {
        self.0.0 = self.0.0.saturating_add(more.0);
        let turn = self.0.0 >= SLOTS || wrong!(EachPieceGivesWay);
        if turn && !wrong!(AChangeKeepsItsCpu) {
            self.0 = Pages(0);
            gives_way(at, me)
        }
    }
}
/// In the middle of something long the others have a turn. But whoever has been killed ends first, and hears of that in its next step.
fn gives_way<S: Sys>(at: &mut At<'_, ChangeL>, me: &Current<'_, S>) {
    if me.word().alive().is_ok() || wrong!(TheKilledGiveWay) {
        S::pauses(&mut at.lend())
    }
}
/// Whoever looks for a mapping goes over so many in one hold of the list, and then gives way. Among half a million of them each takes
/// about 0.2 µs *(measured on KVM, x86-64)*.
const IN_ONE_LOOK: usize = 256;
/// What a new space gets from the one that it's a copy of. It has page tables of its own already, and they are empty.
struct Theirs<S: Sys> {
    /// From the first mapping that goes [otherwise](Goes::As) to the end of the last.
    otherwise: Option<VaRange>,
    mappings: AllMapped<S>,
    front: Front<S>,
    /// A mapping of the parent [does](Mapped::has_copies).
    has_copies: bool,
}
impl<S: Sys> Theirs<S> {
    /// The child gets a list of its own, with the same pages. If one of them has as many owners as it may, there is no child.
    fn owns(
        &mut self,
        block: &Block<S>,
        nr: BlockNr,
        room: BlockRoom<S>,
        mut list: List<S>,
    ) -> Result<(), NoMemory> {
        let old = must(block.settled(), TWO_OWNERS);
        let mut names = Names::NOTHING;
        for (part, _) in parts_in(&self.mappings, nr) {
            let first = place(part.start);
            names = names.and(list.names(&old, first..first + part.pages.0)?)
        }
        S::count(Count::ListCopied);
        self.front.add(nr, room, Block::with(list, names));
        Ok(())
    }
}
/// What is mapped in this block.
fn parts_in<S: Sys>(
    all: &AllMapped<S>,
    nr: BlockNr,
) -> impl Iterator<Item = (VaRange, &Mapping<S>)> {
    let end = end_of(nr.start(), Pages(SLOTS));
    let mut next = Some(nr.start());
    iter::from_fn(move || {
        let from = next.take().filter(|from| from.get() < end)?;
        let (at, mapping) = first_mapped(all, VaRange::up_to(from, end))?;
        let part = VaRange::up_to(at.max(from), end_of(at, mapping.pages).min(end));
        next = UserVa::new(part.end());
        Some((part, mapping))
    })
}
/// A fork that isn't over.
struct Half<S: Sys, F> {
    /// What the new space gets.
    theirs: Theirs<S>,
    /// `None` once that is all of it.
    next: Option<Next>,
    /// Which mappings it gets.
    goes: F,
    /// A step found no memory for one of these at once, and now it's there. So the same step comes again, and goes on.
    room: Option<Room<S>>,
    block_room: Option<BlockRoom<S>>,
    list: Option<List<S>>,
}
impl<S: Sys, F> Half<S, F> {
    fn takes(&mut self, at: &mut At<'_, ChangeL>, lacks: Lacks) -> Result<(), TakeError> {
        match lacks {
            Lacks::Mapping(why) => self.room = Some(Vacant::after(at, why)?),
            Lacks::List(why) => self.block_room = Some(Vacant::after(at, why)?),
            Lacks::Copies(_) if wrong!(AForksOwnListIsRefused) => return Err(TakeError::NoMemory),
            Lacks::Copies(why) => {
                self.list = Some(List::new(S::memory().frames.take_after(at, why)?))
            }
        }
        Ok(())
    }
}
/// There was no memory for this at once: a place in the list of mappings, or a list for a block or its place.
enum Lacks {
    Mapping(NotAtOnce),
    List(NotAtOnce),
    /// A child's own list for a block that has copies of a file.
    Copies(NotAtOnce),
}
/// Why a hold of the list ends before all is done.
enum Stops<E> {
    /// Nobody can wait for memory here. So the list is let go, that comes, and then it goes on from the same place. Nothing has changed
    /// for that yet.
    Lacks(Lacks),
    Ends(E),
}
impl<E> From<Lacks> for Stops<E> {
    fn from(lacks: Lacks) -> Self {
        Stops::Lacks(lacks)
    }
}
impl<E: From<Killed>> From<Killed> for Stops<E> {
    fn from(why: Killed) -> Self {
        Stops::Ends(why.into())
    }
}
/// What a fork does next. It goes over all of the space once in each stage, and each is there for the first of its kind that is
/// not below this place.
///
/// All that needs memory comes before the first entry changes.
#[derive(Clone, Copy)]
enum Next {
    /// The child gets this mapping. `None` is behind the last address.
    Mapping(Option<UserVa>),
    /// It gets the list of this block, too, if it has any mapping there. Otherwise it would keep the pages in use for nothing. If it
    /// has some and others stay here, the pages of those come along. No mapping there reaches them, as after a [heap that
    /// shrinks](Rooms::lists).
    ///
    /// Pages that nobody has used go back first ([`unused`]). So this stage comes by more than once if the block may have some.
    List(BlockNr),
    /// No entry of this block allows a write any more.
    Rights(BlockNr),
    /// A test build looks at each entry once more.
    Look(BlockNr),
}
impl Next {
    const FIRST: Next = Next::Mapping(UserVa::new(0));
    /// Where the stage behind this one begins.
    fn stage_behind(self) -> Option<Next> {
        let first = BlockNr(0);
        match self {
            Next::Mapping(_) => Some(Next::List(first)),
            Next::List(_) => Some(Next::Rights(first)),
            Next::Rights(_) => cfg!(debug_assertions).then_some(Next::Look(first)),
            Next::Look(_) => None,
        }
    }
}
/// A fork asks this before each of its turns, so a kill never waits for all of a big one.
fn goes_on<S: Sys>(me: &Current<'_, S>) -> Result<(), Killed> {
    if wrong!(AForkIsDeaf) {
        return Ok(());
    }
    me.word().alive()
}

/// For the mistakes: whether a change that ends like this lets go of the list before every CPU has flushed.
fn flushes_later<T, E>(done: &Result<T, E>) -> bool {
    match done {
        Ok(_) => [wrong!(AChangeFlushesLater), wrong!(NobodyMindsAnOldEntry)].contains(&true),
        Err(_) => wrong!(AFailedChangeFlushesLater),
    }
}

type AllMapped<S> = Map<UserVa, Mapping<S>, S, Gaps>;
/// The mapping that has this page, and where it starts.
fn mapped_at<S: Sys>(all: &AllMapped<S>, va: UserVa) -> Option<(UserVa, &Mapping<S>)> {
    let (at, mapping) = all.up_to(&va)?;
    (va.get() < end_of(*at, mapping.pages)).then_some((*at, mapping))
}
/// The lowest one that has a page in `range`.
fn first_mapped<S: Sys>(all: &AllMapped<S>, range: VaRange) -> Option<(UserVa, &Mapping<S>)> {
    mapped_at(all, range.start).or_else(|| {
        let (at, mapping) = all.starting_at(&range.start)?;
        (at.get() < end_of(range.start, range.pages)).then_some((*at, mapping))
    })
}

impl<S: Sys> Layout<S> {
    fn new(tables: Tables<S>) -> Layout<S> {
        Layout {
            mappings: Map::new(),
            front: Front::new(),
            tables,
            moves: None,
            is_ahead: false,
            is_forking: false,
        }
    }
    /// Whoever has `change` isn't done, and has let go of the list all the same. Not every CPU may have heard of what has changed so far,
    /// but whoever needs that to be over knows it, and [waits](Space::with_page).
    fn is_halfway(&self) -> bool {
        self.is_ahead || self.is_forking
    }
    /// All that start there or behind it, from the lowest on, and where each does.
    fn each_from(&self, from: UserVa) -> impl Iterator<Item = (UserVa, &Mapping<S>)> {
        let mut next = Some(from);
        iter::from_fn(move || {
            let (at, mapping) = self.mappings.starting_at(&next?)?;
            next = UserVa::new(end_of(*at, mapping.pages));
            Some((*at, mapping))
        })
    }
    /// The mapping that has this page, and where it starts.
    fn at(&self, va: UserVa) -> Option<(UserVa, &Mapping<S>)> {
        mapped_at(&self.mappings, va)
    }
    /// The same with its rights, if they allow this.
    ///
    /// Two questions in one answer, because each way out of [`repair`](Space::repair) makes its frame larger (STACK).
    fn allows(&self, va: UserVa, access: Access) -> Option<(UserVa, &Mapping<S>, Rights)> {
        let (start, mapping) = self.at(va)?;
        let rights = mapping.rights.filter(|rights| may(*rights, access))?;
        Some((start, mapping, rights))
    }
    /// A cut of a file may have to take a page out of this block, and can't wait for memory then. So nobody shares its list with a child.
    /// This goes by each of our own mappings there. What lies in a list without a mapping is no copy.
    fn has_copies_in(&self, block: &Block<S>, nr: BlockNr) -> bool {
        let looks_at = if wrong!(AForkLooksAtOneMapping) {
            1
        } else {
            SLOTS
        };
        let mut parts = parts_in(&self.mappings, nr).take(looks_at);
        parts.any(|(part, mapping)| {
            let mut pages = slots_of(&block.list, part).iter();
            mapping.what.has_copies() && pages.any(|page| page.frame().is_some())
        })
    }
    /// What it takes to put a page there, but for how many pages.
    #[inline(never)]
    fn needs(
        &self,
        page: UserVa,
        what: &Mapped<S>,
        found: &Found,
        access: Access,
        tables: Missing,
    ) -> Needs {
        let nr = BlockNr::of(page);
        // Whoever puts a page there changes the list, also if it's an image's or everybody's and takes no memory.
        let changes = match found {
            Found::NoBlock | Found::Nothing => {
                let is_a_files = what.file().is_some();
                !is_a_files || what.has_copies() && matches!(access, Access::Write)
            }
            Found::Shared(_) => matches!(access, Access::Write),
            Found::Own => false,
        };
        let is_new = matches!(found, Found::NoBlock);
        Needs {
            pages: Pages(0),
            room: is_new,
            list: is_new || changes && self.front.is_shared(nr),
            their_block: false,
            tables,
            #[cfg(carrick_planted)]
            object_page: !wrong!(AnObjectPageNeverWaits)
                && matches!(found, Found::NoBlock | Found::Nothing)
                && what.has_object(),
        }
    }
    /// The page's entry allows it by now.
    #[inline(never)]
    fn was_right(
        &self,
        (va, access): (UserVa, Access),
        page: UserVa,
        what: &Mapped<S>,
        has: &mut Supplies<S>,
    ) -> Result<Frame, NotYet> {
        if wrong!(StaleRefusalIsAFault) {
            return Err(self.refuses(va, access));
        }
        let waits = matches!(what, Mapped::Private(_)) || !wrong!(OnlyPrivateMemoryWaits);
        if self.is_ahead && waits && !wrong!(NobodyWaitsForANewRight) {
            return Err(NotYet::AChangeIsOver);
        }
        has.was_right = true;
        Ok(self.frame(page, what))
    }
    /// Why nobody may do that there.
    // In a function of its own, for the same reason.
    #[inline(never)]
    fn refuses(&self, va: UserVa, access: Access) -> NotYet {
        let there = self.at(va).filter(|_| !wrong!(EveryFaultIsNothingThere));
        let has_page = || {
            let nobody = matches!(self.front.find(va), Found::NoBlock | Found::Nothing);
            !nobody && !wrong!(ARefusedPageIsNew)
        };
        NotYet::Never(TouchError::Fault(match there {
            None => NoAccess::NothingThere,
            Some((_, mapping)) if mapping.rights.is_none() => NoAccess::NotAllowed,
            Some(_) if has_page() => NoAccess::PageNotAllowed,
            Some(_) if matches!(access, Access::Execute) => NoAccess::OnlyData,
            Some(_) => NoAccess::NotAllowed,
        }))
    }
    fn whose(&self, va: UserVa) -> Option<(Whose, Rights)> {
        const EVERYTHING: Rights = Rights {
            write: true,
            execute: true,
        };
        let (start, mapping) = self.at(va)?;
        let rights = match mapping.rights {
            None if wrong!(WhatIsShutIsSomebodys) => EVERYTHING,
            rights => rights?,
        };
        let behind = va.get() - start.get();
        let at = Within {
            pages: Pages(index(behind / PAGE as u64)),
            bytes: must((behind % PAGE as u64).try_into().ok(), "a page is small"),
        };
        let whose = match mapping.what.whose(at)? {
            Whose::CopyOf(_)
                if self.front.has_own_page(va) && !wrong!(ACopiedFilePageIsStillTheFiles) =>
            {
                Whose::Own
            }
            whose @ (Whose::Own | Whose::CopyOf(_) | Whose::Shared(_)) => whose,
        };
        Some((whose, rights))
    }
    /// A mapping like the one that has this page, from there on, and so many `pages` long. That may be more than there is.
    fn goes_on_from(&self, start: UserVa, pages: Pages) -> Mapping<S> {
        let (first, mapping) = must(self.at(start), NOBODY_ELSE);
        let before = if wrong!(AMovedPartBeginsAnew) {
            start
        } else {
            first
        };
        let skipped = Pages(index((start.get() - before.get()) / PAGE as u64));
        mapping.cut(skipped, pages)
    }
    /// The lowest mapping that has a page in `range`.
    fn first_in(&self, range: VaRange) -> Option<(UserVa, &Mapping<S>)> {
        first_mapped(&self.mappings, range)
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
    /// The first mapping from `from` on that shows pages which its file loses, and where those are. Or none among so many mappings, and
    /// where to go on, if there is more. `loses` says for a mapping from which page on its file loses them.
    fn shows_lost(
        &self,
        from: UserVa,
        mut loses: impl FnMut(&Mapped<S>, &Data<S>) -> Option<PageNr>,
    ) -> (Option<VaRange>, Option<UserVa>) {
        let start = self.at(from).map_or(from, |(start, _)| start);
        for (looked, (start, mapping)) in self.each_from(start).enumerate() {
            if looked == IN_ONE_LOOK {
                let next = if wrong!(ACutLeavesOneOut) {
                    UserVa::new(end_of(start, mapping.pages))
                } else {
                    Some(start)
                };
                return (None, next.filter(|_| !wrong!(ACutLooksOnce)));
            }
            S::step();
            let Some((file, shows)) = mapping.what.file() else {
                continue;
            };
            let Some(first) = loses(&mapping.what, file) else {
                continue;
            };
            let end = end_of(start, mapping.pages);
            let before = Pages(index(first.0.saturating_sub(shows.0)));
            let pages = VaRange {
                start,
                pages: mapping.pages,
            };
            let shown = behind(pages, before).filter(|_| before < mapping.pages);
            let shown = shown.map(|shown| VaRange::up_to(shown.start.max(from), end));
            if let Some(shown) = shown.filter(|shown| shown.pages > Pages(0)) {
                return (Some(shown), None);
            }
        }
        (None, None)
    }
    /// The page that has an entry here, in a mapping of `what`. A file's page is in no list. Any other one comes into the list before its entry.
    fn frame(&self, page: UserVa, what: &Mapped<S>) -> Frame {
        let its = self.front.frame_at(page);
        if its.is_none() && what.file().is_some() {
            return must(self.tables.frame(page), "it has an entry");
        }
        self.front.frame(page)
    }
    /// A file's page is there, and gets its entry. Its block is there, and `has` has the tables.
    fn enters_a_files(
        &mut self,
        page: UserVa,
        frame: Frame,
        rights: Rights,
        has: &mut Supplies<S>,
    ) {
        let block = must(self.front.blocks.get_mut(&BlockNr::of(page)), NO_SLOT);
        let names = &mut block.names;
        (self.tables).fill_a_files(page, frame, rights, names, &mut has.tables);
        self.tables.publish()
    }
    /// Nobody has touched the mapping that begins there, until now.
    fn first_touch(&mut self, start: UserVa, access: Access) {
        let unnoticed = wrong!(AReadLeavesNoTrace) && !matches!(access, Access::Write);
        if !unnoticed && !wrong!(ATouchLeavesNoTrace) {
            let mapping = self.mappings.get_mut(&start);
            must(mapping, "it was there just now").is_touched = true
        }
    }
    /// How many pages the first touch of `page` brings, that one included. They are as many as already lie right before it, up to
    /// [`NEW_AT_ONCE`]. So whoever goes through new memory in order takes few faults, and whoever touches a page here and there gets
    /// one for each.
    ///
    /// They are all `nearby`, and end before the first page that is there. Only memory that begins as zeros comes like that, and only
    /// if nobody may run it: code is published page by page.
    fn new_pages(&self, mapping: &Mapping<S>, nearby: Nearby, page: UserVa) -> Pages {
        const ALONE: Pages = Pages(1);
        let is_code = mapping.rights.is_some_and(|rights| rights.execute);
        let is_code = is_code && !wrong!(NewCodeComesInMany);
        if !matches!(mapping.what, Mapped::Private(None)) || is_code {
            return ALONE;
        }
        let Some(block) = self.front.blocks.get(&BlockNr::of(page)) else {
            return ALONE;
        };
        let (before, from_here) = block.list.slots().split_at(place(page));
        let is_there = |slot: &&PageSlot<S>| slot.frame().is_some();
        let Pages(ours) = nearby.before(page);
        let before = before.iter().rev().take(ours.min(NEW_AT_ONCE));
        let many = if wrong!(ATouchAlwaysBringsMany) {
            NEW_AT_ONCE
        } else {
            before.take_while(is_there).count()
        };
        let many = if wrong!(ATouchBringsOnlyItself) {
            ALONE.0
        } else {
            many
        };
        let Pages(many) = nearby.from(page, Pages(many)).range().pages;
        let from_here = from_here.iter().take(many);
        let free = if wrong!(NewPagesCoverAnother) {
            from_here.count()
        } else {
            from_here.take_while(|slot| !is_there(slot)).count()
        };
        Pages(free.max(ALONE.0))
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
    ///
    /// A block that [goes whole](Layout::goes_whole) is a piece of its own, whatever is in it. If another space has its list too, it
    /// can't be more than one: in between, a new mapping would have the old one's pages.
    fn piece(&self, range: VaRange, to: &Becomes<'_, S>) -> Piece {
        let (mut left, pages_go) = match to {
            Becomes::Free | Becomes::Empty | Becomes::Forgotten | Becomes::New(_) => {
                (AT_ONCE, true)
            }
            Becomes::Other(_) => (SLOTS, false),
        };
        let part = |end: u64| Piece {
            range: VaRange::up_to(range.start, end),
            is_whole: false,
        };
        let mut most = part(range.end());
        let mut turns = Turns(Some(range), AT_ONCE);
        while let Some(turn) = turns.next(&self.front) {
            let nr = BlockNr::of(turn.start);
            if pages_go && self.goes_whole(nr, range) {
                if turn.start > range.start {
                    most = part(turn.start.get());
                    break;
                }
                let end = end_of(nr.start(), Pages(SLOTS)).min(range.end());
                return Piece {
                    is_whole: true,
                    ..part(end)
                };
            }
            if turn.pages.0 > left {
                most = part(turn.start.get() + (left * PAGE) as u64);
                break;
            }
            left -= turn.pages.0
        }
        let mut end = range.start.get();
        for _ in 0..AT_ONCE {
            let rest = UserVa::new(end).filter(|start| start.get() < most.range.end());
            let rest = rest.map(|start| VaRange::up_to(start, most.range.end()));
            let Some(mapped) = rest.and_then(|rest| self.part_in(rest)) else {
                return most;
            };
            end = mapped.range.end()
        }
        part(end)
    }
    /// Nothing is mapped in this block but in `range`. If all that goes, the block goes, and its list with it, as it is. So nobody
    /// looks at the pages while the list of mappings is held, and one flush does for all of them. If another space has the list
    /// too, nobody needs one of their own for that, so it takes no memory.
    fn goes_whole(&self, nr: BlockNr, range: VaRange) -> bool {
        let stays = wrong!(OnlyASharedBlockGoesWhole) && !self.front.is_shared(nr);
        if stays || wrong!(NoBlockGoesWhole) {
            return false;
        }
        let is_free = |start: Option<UserVa>, end: u64| {
            let beside = start.filter(|start| start.get() < end);
            beside.is_none_or(|start| self.first_in(VaRange::up_to(start, end)).is_none())
        };
        is_free(Some(nr.start()), range.start.get())
            && is_free(UserVa::new(range.end()), end_of(nr.start(), Pages(SLOTS)))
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
            Becomes::Forgotten => 0,
            Becomes::Free | Becomes::Empty => in_the_middle.into(),
            Becomes::New(_) => 1 + usize::from(in_the_middle) + usize::from(goes_on),
            Becomes::Other(..) => {
                let [first, last] = self.cuts(range);
                // Until the last piece there is something behind that isn't changed yet.
                usize::from(first) + usize::from(last || goes_on) + usize::from(goes_on)
            }
        }
    }
    /// How many lists it takes to make this of `range`: one for each block that [loses](Layout::loses) pages there, and stays
    /// because something else is mapped in it. Those are at the two ends. A change of rights leaves the lists as they are. No
    /// fork comes before the last piece, so it's never more.
    ///
    /// Bare: a count of lists.
    fn lacks_lists(&self, range: VaRange, to: &Becomes<'_, S>) -> usize {
        self.needs_lists(range, to).into_iter().flatten().count()
    }
    /// Those blocks.
    fn needs_lists(&self, range: VaRange, to: &Becomes<'_, S>) -> [Option<BlockNr>; 2] {
        if let Becomes::Other(_) = to {
            return [None, None];
        }
        let [first, last] = [0, range.pages.0 - 1].map(|n| BlockNr::of(page_of(range, n)));
        [Some(first), Some(last).filter(|last| *last != first)]
            .map(|nr| nr.filter(|nr| self.loses(*nr, range) && !self.goes_whole(*nr, range)))
    }
    /// Another space has the list of this block too, and `range` has pages of it.
    fn loses(&self, nr: BlockNr, range: VaRange) -> bool {
        let Some(block) = self.front.blocks.get(&nr) else {
            return false;
        };
        let start = nr.start().max(range.start);
        let end = end_of(nr.start(), Pages(SLOTS)).min(range.end());
        let pages = || slots_of(&block.list, VaRange::up_to(start, end)).iter();
        block.list.is_shared() && pages().any(|page| page.frame().is_some())
    }
    /// From now on no other space has the list of this block. Its pages are the same, and others may still have each of them.
    /// Those that no mapping reaches any more stay behind ([`Rooms::lists`]).
    ///
    /// **It counts a page also if that is about to go.** Until every CPU has flushed, one of ours may still read it. So nobody
    /// else may find that they are alone with it before that. For the same reason the old list goes only when the new one has
    /// counted all its pages. So nobody has to flush for that.
    ///
    /// If one of the pages has as many owners as it may, the new list goes with what it has counted, and nothing has changed.
    fn own(&mut self, nr: BlockNr, mut new: List<S>) -> Result<(), NoMemory> {
        let block = must(self.front.blocks.get(&nr), NO_SLOT);
        check(
            !block.is_open,
            "PAGE: a shared list has a page that may be written",
        );
        #[cfg(carrick_planted)]
        if wrong!(TheOldListGoesFirst) {
            block.list.goes_too_early()
        }
        let old = must(block.settled(), TWO_OWNERS);
        let end = end_of(nr.start(), Pages(SLOTS));
        let (mut next, mut named) = (Some(nr.start()), Names::NOTHING);
        while let Some(part) = next.and_then(|at| self.part_in(VaRange::up_to(at, end))) {
            let first = place(part.range.start);
            match new.names(&old, first..first + part.range.pages.0) {
                Ok(names) => named = named.and(names),
                Err(why) => {
                    if wrong!(ARefusedListKeepsItsPages) {
                        #[expect(clippy::mem_forget, reason = "that's the mistake")]
                        mem::forget(new)
                    }
                    return Err(why);
                }
            }
            next = UserVa::new(part.range.end()).filter(|at| at.get() < end)
        }
        S::count(Count::ListCopied);
        let old = self.front.gets(nr, new, named);
        if wrong!(TheOldListGoesFirst) {
            #[expect(clippy::mem_forget, reason = "it went before")]
            mem::forget(old)
        }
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
/// What goes in one hold of the list.
#[derive(Clone, Copy)]
struct Piece {
    range: VaRange,
    /// It's all that is mapped in one block, and that goes as it is.
    is_whole: bool,
}
/// Memory for the list of mappings and for the pages that they have, taken before anything there changes.
struct Rooms<S: Sys> {
    places: [Option<Room<S>>; 4],
    /// For the blocks at both ends, if another space has their lists too.
    ///
    /// Whoever only takes pages away can do without. A heap that shrinks can't say that there is no memory: its program would
    /// take that for done (brk(2)). So the pages stay in the list then. No mapping reaches them, and the other space has them
    /// anyway. They go when the space gets a list of its own there, with the block, or when something else is mapped there.
    lists: [Option<List<S>>; 2],
    /// There was no memory for a list, and it goes on without.
    lacks_lists: bool,
    /// Nothing has changed before it has all that the change needs. After that it needs no more.
    is_ready: bool,
    /// A page has gone, in this piece or in one before.
    has_taken: bool,
}
impl<S: Sys> Rooms<S> {
    const fn none() -> Rooms<S> {
        Rooms {
            places: [const { None }; 4],
            lists: [None, None],
            lacks_lists: false,
            is_ready: false,
            has_taken: false,
        }
    }
    /// Bare: a count of places.
    fn of_places<H: MayAllocate>(at: &mut At<'_, H>, n: usize) -> Result<Rooms<S>, TakeError> {
        let mut rooms = Rooms::none();
        for place in rooms.places.iter_mut().take(n) {
            *place = Some(Vacant::new(at)?)
        }
        Ok(rooms)
    }
    /// It has so many now, with those that it had already.
    ///
    /// Bare: a count of places, and one of lists.
    fn gets_ready(
        &mut self,
        at: &mut At<'_, LayoutL>,
        places: usize,
        lists: usize,
    ) -> Result<(), Lacks> {
        for place in self.places.iter_mut().take(places) {
            if place.is_none() {
                *place = Some(Vacant::at_once(at).map_err(Lacks::Mapping)?)
            }
        }
        for place in self.lists.iter_mut().take(lists) {
            if place.is_none() && !self.lacks_lists {
                let frame = S::memory().frames.take_at_once(at);
                *place = Some(List::new(frame.map_err(Lacks::List)?))
            }
        }
        self.is_ready = true;
        Ok(())
    }
    /// The one thing that wasn't there at once. The next look at the list says what else is missing.
    fn takes(
        &mut self,
        at: &mut At<'_, ChangeL>,
        lacks: Lacks,
        to: &Becomes<'_, S>,
    ) -> Result<(), TakeError> {
        match lacks {
            Lacks::Mapping(why) => self.put(Vacant::after(at, why)?),
            Lacks::List(why) | Lacks::Copies(why) => match S::memory().frames.take_after(at, why) {
                Ok(frame) => {
                    if let Some(place) = self.lists.iter_mut().find(|place| place.is_none()) {
                        *place = Some(List::new(frame))
                    }
                }
                Err(TakeError::NoMemory) if to.does_without_lists() => self.lacks_lists = true,
                Err(why) => return Err(why),
            },
        }
        Ok(())
    }
    fn get(&mut self) -> Room<S> {
        must(
            self.places.iter_mut().find_map(Option::take),
            "a place for each end was taken",
        )
    }
    /// More than four are never needed at once: for what is before and behind a new mapping, for that itself, and for its next
    /// piece.
    fn put(&mut self, room: Room<S>) {
        if let Some(place) = self.places.iter_mut().find(|place| place.is_none()) {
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
///
/// After a fork both spaces have the same list for each block, and whoever changes one gets a list of its own first. So a fork
/// costs what the blocks do, and not the pages in them.
struct Front<S: Sys> {
    /// All frames that the lists name, and their own.
    named: Named,
    blocks: Map<BlockNr, Block<S>, S>,
}
/// What a space has for 2 MiB.
struct Block<S: Sys> {
    /// Its pages. Other spaces may have the same list.
    list: List<S>,
    /// Some entry of this space may allow a write to one of them that isn't everybody's, so the next fork has to look. Whoever
    /// writes such an entry says so ([`Turn::notes`]), and only a fork that has gone over all of the block takes it back. Nobody
    /// has it open while others have the list.
    is_open: bool,
    /// A bit for each turn in which a page may be [unused](PageSlot::unused).
    ///
    /// Bare: one bit for each turn.
    unused: u8,
    /// A bit for each turn that *may* hold pages left behind in `list` with no mapping reaching them (#5045).
    ///
    /// Because a bit says "maybe", it may be stale (for example, if something was mapped at that place again
    /// before the reclaim search came).
    ///
    /// **Who sets bits:**
    /// - [`Front::take_out`] (via [`Space::pages_go`]) when unmapping under `NoMemory` leaves pages in a shared
    ///   `list` (marking the list's frame word with `MARKED`, or calling [`Frames::more_unused`] if the other owner
    ///   dropped concurrently).
    /// - [`Block::share_if_shared`] during a fork on a still-shared marked block, copying `left_behind` to the
    ///   child's block (unshared blocks settle their `left_behind` turns before sharing).
    ///
    /// A whole-block move in [`Front::moves`] carries `left_behind` along inside its [`Block`].
    ///
    /// **Who clears bits:**
    /// - [`Block::new`] initializes it to `0`.
    /// - [`Front::gets`] (called by [`Layout::own`]) clears it to `0` when copying only currently mapped ranges
    ///   into a fresh private `list`.
    /// - [`Front::settled_left_behind`] (called by [`Space::reclaim_left_behind`]) clears bit `turn` after
    ///   checking `layout.mappings` and dropping every unmapped slot in that turn.
    /// - [`Front::remove`] drops the whole block.
    ///
    /// Bare: one bit for each turn.
    left_behind: u8,
    /// How many pages of RAM the list names. While others have it too, nothing comes or goes, and this knows the number.
    ///
    /// If the block [is open](Block::is_open), it doesn't count: then a page comes beside others and nobody says so here. If it isn't, whoever
    /// brings a page or takes one says that nobody knows the number any more. So a fork counts each block where somebody has written since the
    /// last one, or where pages have come or gone, also only for reading.
    names: InAList,
}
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
    pub(crate) fn next(self) -> BlockNr {
        BlockNr(self.0 + 1)
    }
    /// All its addresses. The last one of the highest block is no user address.
    fn range(self) -> VaRange {
        VaRange {
            start: self.start(),
            pages: Pages(SLOTS),
        }
    }
    /// All its places, as many at a time as one hold of the lock takes.
    fn turns(self) -> impl Iterator<Item = VaRange> {
        (0..SLOTS / AT_ONCE).map(move |n| VaRange {
            start: page_of(self.range(), n * AT_ONCE),
            pages: Pages(AT_ONCE),
        })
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
/// Nobody can write to the `old` one meanwhile, because more than one has it. Or it's a file's, and then somebody may.
fn copy_page<S: Sys>(old: Copied, new: &Counted<S>) {
    if old.writes == Writes::Others {
        // SAFETY: a whole page that the file keeps. Whoever else writes there does it word by word too, or is a program.
        unsafe { Racy::new(S::A::window(old.from), PAGE) }.move_to(&new.bytes());
        S::count(Count::PageCopied);
        return;
    }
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
/// What [`Front::take_out`] did for one turn.
enum Taken {
    Nothing,
    Took,
    /// Pages stayed in a shared list whose frame word is now marked.
    LeftBehindShared,
    /// Pages stayed in a list whose other owner dropped concurrently, so the caller notifies `more_unused`.
    LeftBehindAlone,
}
/// What a space has of its own for one page.
enum Found {
    /// Nobody has touched it, nor any other page of its block.
    NoBlock,
    /// Nobody has touched it.
    Nothing,
    /// Others have it too, or all of the list, or it's an image's.
    Shared(Frame),
    Own,
}
impl<S: Sys> Front<S> {
    const fn new() -> Front<S> {
        let named = Named::NOTHING;
        Front {
            blocks: Map::new(),
            named,
        }
    }
    /// The first block that is there, from this one on.
    fn block_from(&self, nr: BlockNr) -> Option<BlockNr> {
        self.blocks.starting_at(&nr).map(|(nr, _)| *nr)
    }
    /// A file's pages don't come to places where the space has one of its own. A child has copies that have no entry yet.
    fn covers(&self, turn: VaRange, files: &mut [Option<Frame>]) {
        for (file, own) in files.iter_mut().zip(self.slots(turn)) {
            if own.frame().is_some() && !wrong!(ANeighbourHidesACopy) {
                *file = None
            }
        }
    }
    /// The first page that is there, from the start of this range on.
    fn lowest(&self, range: VaRange) -> Option<UserVa> {
        let mut turns = Turns(Some(range), SLOTS);
        let is_there = |va: &UserVa| self.slot(*va).frame().is_some();
        iter::from_fn(|| turns.next(self))
            .flat_map(each_page)
            .find(is_there)
    }
    fn add(&mut self, nr: BlockNr, room: BlockRoom<S>, block: Block<S>) {
        self.named.more(block.holds());
        let old = self.blocks.insert(room, nr, block);
        check(old.is_none(), "PAGE: a block takes the place of another")
    }
    /// It's there, and no place in it has a page, or an entry of a file's.
    fn is_empty(&self, nr: BlockNr) -> bool {
        let block = must(self.blocks.get(&nr), NO_SLOT);
        block.names.files() == Pages(0) && block.list.is_empty()
    }
    /// So many of the lists go, the lowest first. Says whether that was all.
    ///
    /// Bare: a count of lists.
    fn lets_go(&mut self, lists: usize) -> bool {
        let lowest = |front: &Front<S>| front.block_from(BlockNr(0));
        for _ in 0..lists {
            let Some(nr) = lowest(self) else { break };
            drop(self.takes_away(nr))
        }
        lowest(self).is_none()
    }
    /// The block isn't here any more, and what it holds doesn't count.
    fn takes_away(&mut self, nr: BlockNr) -> Block<S> {
        let block = must(self.blocks.remove(&nr), NO_SLOT);
        self.named.fewer(block.holds());
        block
    }
    /// The space has ended, and nothing is left but its lists. For a test build.
    fn check_names(&mut self, counts: &counts::OfASpace) {
        while let Some(nr) = self.block_from(BlockNr(0)) {
            let block = self.takes_away(nr);
            check(
                block.known().is_none_or(|n| n == block.list.names_now()),
                "PAGE: a list names other pages than its space knows",
            )
        }
        counts.check_names_nothing(self.named)
    }
    /// No mapping reaches into it any more, or it has no page. Returns its list, which may still have pages, and says how many page
    /// tables nobody needs any more.
    fn remove(&mut self, nr: BlockNr) -> (List<S>, Missing) {
        (self.takes_away(nr).list, self.tables_without(nr))
    }
    /// How many page tables nobody needs now that this block is gone: its own, and one for each 1 GiB and each 512 GiB around it in
    /// which no other block is.
    fn tables_without(&self, nr: BlockNr) -> Missing {
        let is_alone = |blocks: &usize| {
            let first = BlockNr(nr.0 / blocks * blocks);
            let next = self.block_from(first);
            next.is_none_or(|next| next.0 >= first.0 + blocks) && !wrong!(UpperTablesStay)
        };
        let around = [SLOTS, SLOTS * SLOTS];
        Missing(1 + around.iter().take_while(|blocks| is_alone(blocks)).count())
    }
    /// The pages of a step are at their new place from now on. No entry has any of them. Returns whether the old block has gone,
    /// because no page is left in it, and none `comes_to` it any more.
    fn moves(&mut self, step: &Step, comes_to: impl FnOnce(BlockNr) -> bool) -> bool {
        let [old, new] = [step.from, step.to].map(|part| BlockNr::of(part.start));
        let (room, mut block) = must(self.blocks.take(&old), NO_SLOT);
        if step.is_whole() {
            match self.blocks.get_mut(&new) {
                Some(there) => {
                    check(there.list.is_empty(), OCCUPIED);
                    *there = block;
                    // The list that was ready there.
                    self.named.fewer(Names::own(Pages(1)))
                }
                None => {
                    // It holds what it held.
                    let old = self.blocks.insert(room, new, block);
                    check(old.is_none(), OCCUPIED)
                }
            }
            return true;
        }
        let forgets = usize::from(wrong!(AMoveLosesTheLastPage));
        let pages = |part: VaRange| place(part.start)..place(part.start) + part.pages.0 - forgets;
        let (from, to) = (pages(step.from), pages(step.to));
        let has_pages = |page: &PageSlot<S>| page.frame().is_some();
        if slots_of(&block.list, step.from).iter().any(has_pages) {
            block.names.forgets();
            let theirs = match self.blocks.get_mut(&new) {
                Some(there) => {
                    there.names.forgets();
                    there.list.slots_mut()
                }
                None => None,
            };
            let ours = must(block.list.slots_mut(), SHARED);
            match theirs {
                Some(theirs) => {
                    let both = ours.get_mut(from).zip(theirs.get_mut(to));
                    let (ours, theirs) = must(both, NO_SLOT);
                    check(!theirs.iter().any(has_pages), OCCUPIED);
                    ours.swap_with_slice(theirs)
                }
                // It's the same block, or somebody forgot to bring one.
                None => {
                    check(old == new, NO_SLOT);
                    for (from, to) in from.zip(to) {
                        check(ours.get(to).is_some_and(|to| !has_pages(to)), OCCUPIED);
                        ours.swap(from, to)
                    }
                }
            }
            if block.has_any_unused() && !wrong!(AMoveForgetsWhatCameAlong) {
                let there = if old == new {
                    Some(&mut block)
                } else {
                    self.blocks.get_mut(&new)
                };
                must(there, NO_SLOT).notes_unused(step.to)
            }
        }
        let goes = block.names.files() == Pages(0)
            && block.list.is_empty()
            && (!comes_to(old) || wrong!(ABlockGoesBeforeItsPagesCome));
        if goes {
            // Only its list is left.
            self.named.fewer(Names::own(Pages(1)))
        } else {
            self.blocks.insert(room, old, block);
        }
        goes
    }
    fn find(&self, va: UserVa) -> Found {
        let Some(block) = self.blocks.get(&BlockNr::of(va)) else {
            return Found::NoBlock;
        };
        let others = block.list.others();
        let page = self.slot(va);
        match page.frame() {
            None => Found::Nothing,
            Some(frame) if others.have(page) || wrong!(LastHolderCopies) => Found::Shared(frame),
            Some(_) => Found::Own,
        }
    }
    /// In a block that is there. It's empty if nobody has touched the page.
    fn slot(&self, va: UserVa) -> &PageSlot<S> {
        must(self.slots(one_page(va)).first(), NO_SLOT)
    }
    /// The page there, if somebody has touched it.
    fn frame_at(&self, va: UserVa) -> Option<Frame> {
        let block = self.blocks.get(&BlockNr::of(va))?;
        slots_of(&block.list, one_page(va)).first()?.frame()
    }
    /// The same for a turn: it lies in one block.
    fn slots(&self, turn: VaRange) -> &[PageSlot<S>] {
        let block = must(self.blocks.get(&BlockNr::of(turn.start)), NO_SLOT);
        slots_of(&block.list, turn)
    }
    /// Whether another space has the list of this block, too.
    fn is_shared(&self, nr: BlockNr) -> bool {
        must(self.blocks.get(&nr), NO_SLOT).list.is_shared()
    }
    /// Whether some entry of this space may allow a write in this block.
    fn is_open(&self, nr: BlockNr) -> bool {
        must(self.blocks.get(&nr), NO_SLOT).is_open || wrong!(AForkLooksEverywhere)
    }
    /// None does any more. Before this, the fork has [counted](Self::isnt_counted) what the block's list names, or noted that nobody has.
    /// Nothing has come since.
    fn close(&mut self, nr: BlockNr) {
        must(self.blocks.get_mut(&nr), NO_SLOT).is_open = false
    }
    /// The fork closes this block, and the child doesn't get it. So nobody counts what its list names. As long as it was open, whoever
    /// brought a page beside others didn't say so.
    fn isnt_counted(&self, nr: BlockNr) {
        let block = must(self.blocks.get(&nr), NO_SLOT);
        if block.is_open && !wrong!(AClosedBlockKeepsItsNumber) {
            block.names.forgets()
        }
    }
    /// For whoever writes entries for these pages.
    fn turn(&mut self, range: VaRange) -> Turn<'_, S> {
        let block = must(self.blocks.get_mut(&BlockNr::of(range.start)), NO_SLOT);
        let Block {
            list,
            is_open,
            names,
            ..
        } = block;
        Turn {
            range,
            slots: slots_of(list, range),
            others: list.others(),
            is_open,
            names,
        }
    }
    /// The block has another list from now on (copying only mapped ranges), so no left-behind pages remain.
    /// It names so many. Returns the old list.
    fn gets(&mut self, nr: BlockNr, list: List<S>, names: Names) -> List<S> {
        let block = must(self.blocks.get_mut(&nr), NO_SLOT);
        self.named.fewer(block.holds());
        block.names.now_has(names);
        self.named.more(block.holds());
        block.left_behind = 0;
        mem::replace(&mut block.list, list)
    }
    /// Another page is there from now on. No entry has the old one any more, but a CPU may still use it, so
    /// `out` keeps it until every CPU has flushed. This is the only way to a page's end while its space lives (PAGE).
    ///
    /// If nobody had touched the place, nothing leaves it. Then `out` hears nothing, and this CPU doesn't tell those who wait for memory
    /// that some is on its way.
    fn replace(slot: &mut PageSlot<S>, new: PageSlot<S>, out: &mut Shootdown<'_, S>) {
        Front::<S>::goes_out(mem::replace(slot, new), out)
    }
    fn goes_out(old: PageSlot<S>, out: &mut Shootdown<'_, S>) {
        if wrong!(CountGoesBeforeTheFlush) {
            return;
        }
        if old.frame().is_none() && !wrong!(AnEmptyPlaceIsOnItsWay) {
            return;
        }
        check(out.add(old).is_ok(), "there is room for this part")
    }
    /// Nobody has touched the pages of this turn from now on. If another space has their list too, they stay in it,
    /// marked in `block.left_behind` so they can be reclaimed once the list is unshared ([`Rooms::lists`]).
    fn take_out(&mut self, turn: VaRange, out: &mut Shootdown<'_, S>) -> Taken {
        let block = must(self.blocks.get_mut(&BlockNr::of(turn.start)), NO_SLOT);
        let first = place(turn.start);
        let Some(slots) = block.list.slots_mut() else {
            let mut bits = 0u8;
            for (i, slot) in slots_of(&block.list, turn).iter().enumerate() {
                S::step();
                if slot.frame().is_some() {
                    bits |= 1 << ((first + i) / AT_ONCE);
                }
            }
            if bits == 0 || wrong!(LeftBehindPagesStay) {
                return Taken::Nothing;
            }
            block.note_left_behind(bits);
            return match block.list.mark() {
                Marked::Shared => Taken::LeftBehindShared,
                Marked::Alone => Taken::LeftBehindAlone,
            };
        };
        let slots = slots.get_mut(first..);
        let (mut took, mut held) = (false, Names::NOTHING);
        for slot in slots.into_iter().flatten().take(turn.pages.0) {
            S::step();
            if slot.frame().is_some() {
                held = held.and(slot.names());
                Front::replace(slot, PageSlot::empty(), out);
                took = true
            }
        }
        block.names.forgets();
        self.named.fewer(held);
        if took { Taken::Took } else { Taken::Nothing }
    }
    /// The place has this page from now on. Returns what was there.
    fn puts(&mut self, va: UserVa, new: PageSlot<S>) -> PageSlot<S> {
        must(self.blocks.get(&BlockNr::of(va)), NO_SLOT)
            .names
            .forgets();
        let new_names = new.names();
        let old = mem::replace(self.slot_mut(va), new);
        self.named.more(new_names);
        self.named.fewer(old.names());
        old
    }
    /// Only if no other space has its list. Whoever puts another page there says so: [`puts`](Front::puts).
    fn slot_mut(&mut self, va: UserVa) -> &mut PageSlot<S> {
        let block = self.blocks.get_mut(&BlockNr::of(va));
        let slots = block.and_then(|block| block.list.slots_mut());
        let slot = slots.and_then(|slots| slots.get_mut(place(va)));
        must(slot, SHARED)
    }
    /// The page is there.
    fn frame(&self, va: UserVa) -> Frame {
        let frame = self.slot(va).frame();
        must(frame, "PAGE: an entry for a page that isn't there")
    }
    /// Whether this space has a RAM page of its own here (not an untouched image page).
    fn has_own_page(&self, va: UserVa) -> bool {
        let Some(block) = self.blocks.get(&BlockNr::of(va)) else {
            return false;
        };
        block
            .list
            .slots()
            .get(place(va))
            .is_some_and(|slot| slot.counted().is_some())
    }
    /// A new mapping begins with zeros. So whoever puts one there has taken out all pages.
    fn has_nothing_in(&self, range: VaRange) {
        let mut turns = Turns(Some(range), SLOTS);
        while let Some(turn) = turns.next(self) {
            let nothing = self.slots(turn).iter().all(|page| page.frame().is_none());
            check(nothing, "PAGE: a new mapping has old pages")
        }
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
}
impl<S: Sys> Layout<S> {
    /// Whoever has it alone lets go of it.
    fn tells(&mut self, counts: &counts::OfASpace) {
        self.tables.tells(counts);
        counts.names(self.front.named)
    }
    /// Makes entries for a mapping that has none. Only those pages get one that are there and have a page table, or for which
    /// `spare` has it.
    fn show(
        &mut self,
        start: UserVa,
        mapping: &Mapping<S>,
        rights: Rights,
        mut spare: Option<&mut Spare<S>>,
    ) {
        if rights.execute && !wrong!(ShownCodeNotPublished) {
            self.front.publish_code(start, mapping)
        }
        let mut turns = Turns::of(start, mapping);
        while let Some(turn) = turns.next(&self.front) {
            let turn = self.front.turn(turn);
            self.tables
                .fill(turn, rights, Old::Gone, spare.as_deref_mut());
            self.tables.publish()
        }
    }
    /// Somebody has read a page or run it, and it was there without an entry. Now all others get one that are there too and `nearby`.
    /// Otherwise a child that reads what its parent has would take a fault for each.
    ///
    /// It takes no memory. A write brings its own page only: whoever writes to a page that has an entry already, and that others have
    /// too, has to flush.
    fn bring_neighbours(&mut self, me: &Current<'_, S>, nearby: Nearby, rights: Rights) {
        if !wrong!(ReadBringsOnlyItself) {
            self.enter(me, nearby, rights)
        }
    }
    /// All pages of `around` that are there get an entry, if they have none. They are in one block, and somebody has just touched one
    /// of them. So they have a page table. And nobody flushes, because no CPU remembers that there was nothing.
    fn enter(&mut self, me: &Current<'_, S>, around: Nearby, rights: Rights) {
        let mut turns = Turns(Some(around.range()), AT_ONCE);
        while let Some(turn) = turns.next(&self.front) {
            // Whoever is killed needs none of them, and has the page that it asked for.
            if me.word().alive().is_err() && !wrong!(AReadIsDeaf) {
                return;
            }
            let turn = self.front.turn(turn);
            self.tables.fill(turn, rights, Old::Stays, None);
            if !wrong!(BroughtEntriesArentPublished) {
                self.tables.publish()
            }
        }
    }
    /// From the rights that a mapping has to others.
    fn change_rights(
        &mut self,
        start: UserVa,
        mapping: &Mapping<S>,
        to: Option<Rights>,
        out: &mut Shootdown<'_, S>,
    ) {
        match (mapping.rights, to) {
            (None, Some(rights)) => self.show(start, mapping, rights, None),
            (old, _) => {
                let runs = |rights: Option<Rights>| rights.is_some_and(|r| r.execute);
                if runs(to) && !runs(old) {
                    self.front.publish_code(start, mapping)
                }
                let mut turns = Turns::of(start, mapping);
                while let Some(turn) = turns.next(&self.front) {
                    let to = to.map_or(To::Gone, |to| To::With(to, mapping.what.of_the_files(to)));
                    self.change_turn(turn, to, out)
                }
            }
        }
    }
    fn change_turn(&mut self, turn: VaRange, to: To, out: &mut Shootdown<'_, S>) {
        if wrong!(EachPageGoesDownItself) {
            return each_page(turn)
                .map(one_page)
                .for_each(|page| self.tables.change(self.front.turn(page), to, out));
        }
        self.tables.change(self.front.turn(turn), to, out)
    }
    /// Nobody may write to any page of this block that a child gets a copy of, once `old` is released. Shared memory stays open: one
    /// block can have both kinds of pages, so whoever goes over it looks at each ([`To::ReadOnly`]). Returns how many turns that took.
    ///
    /// If nobody has opened the block since the last fork, it takes none: no entry there allows such a write, and every CPU has known
    /// that since then. It goes over places and not over addresses, because the last block has a place behind the user half.
    ///
    /// Bare: a count of turns.
    fn freeze(
        &mut self,
        me: &Current<'_, S>,
        nr: BlockNr,
        old: &mut Shootdown<'_, S>,
    ) -> Result<usize, Killed> {
        if wrong!(AForkWalksAddresses) {
            each_page(nr.range()).for_each(drop)
        }
        if !self.front.is_open(nr) {
            return Ok(0);
        }
        if wrong!(TheNoteGoesFirst) {
            self.front.close(nr)
        }
        for turn in nr.turns() {
            goes_on(me)?;
            self.change_turn(turn, To::ReadOnly, old);
            let has_pages = || {
                let mut pages = self.front.slots(turn).iter();
                pages.any(|page| page.frame().is_some())
            };
            if wrong!(TheNoteGoesWithTheFirstPages) && has_pages() {
                break;
            }
        }
        // Only now, with nothing left to look at. If a kill comes before that, the next fork looks again.
        self.front.close(nr);
        Ok(nr.turns().count())
    }
    /// No entry of the turn allows a write to a page that anybody else has. And if one allows a write at all, the next fork knows
    /// that it has to look.
    fn audit(&mut self, turn: VaRange) {
        let turn = self.front.turn(turn);
        for (now, page) in self.tables.look_at(turn.range).zip(turn.slots) {
            if page.frame().is_none() {
                continue;
            }
            let writes = now.is_some_and(|now| now.write);
            check(
                !(writes && turn.others.have(page)),
                "PAGE: a shared page may still be written",
            );
            check(
                !(page.may_be_unused() && turn.others.have(page)),
                TWO_OWNERS,
            );
            check(
                !writes || *turn.is_open || page.is_everybodys(),
                "PAGE: a page may be written, and the next fork wouldn't look",
            )
        }
    }
    /// The page tables that nobody needs without this block. Returns how many tables were removed.
    fn tables_go(
        &mut self,
        at: &mut At<'_, LayoutL>,
        nr: BlockNr,
        tables: Missing,
        old: &mut Shootdown<'_, S>,
    ) -> Pages {
        if !old.takes(tables) {
            old.release(at)
        }
        if wrong!(APageTableStays) {
            return Pages(0);
        }
        self.tables.remove(nr.start(), tables, old)
    }
}
const NOBODY_ELSE: &str = "nobody else changes what is mapped";
const NO_SLOT: &str = "PAGE: nobody has touched this block";
const SHARED: &str = "PAGE: a list changes that another space has too";
const OCCUPIED: &str = "PAGE: a page goes where another one is";
const TWO_OWNERS: &str = "PAGE: maybe nobody has used this page, and two spaces have it";
/// A block's place in a space's list of them. It's taken before the lock.
type BlockRoom<S> = Vacant<BlockNr, Block<S>, S>;
/// The places of a turn in the list of its block.
fn slots_of<S: Sys>(list: &List<S>, turn: VaRange) -> &[PageSlot<S>] {
    let behind = list.slots().get(place(turn.start)..);
    let slots = behind.and_then(|slots| slots.get(..turn.pages.0));
    must(slots, NO_SLOT)
}

impl<S: Sys> Pooled for Space<S> {
    /// Its tables go with its fields, and they are on this CPU's list then. Whoever hears that it has closed waits for that.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if cfg!(debug_assertions) {
            let LayoutLock { layout, counts, .. } = &mut self.layout;
            layout.last_look(|layout| layout.front.check_names(counts))
        }
        check(
            !self.is_active(),
            "PAGE: a space ended on a CPU that uses it",
        );
        check(
            !self.owners.somebody_has_it(),
            "LEAVE: a space goes, and a program still has it",
        );
        gives_soon::<S>();
        if !wrong!(ASpaceStaysOpen) {
            self.owners.closes(at)
        }
    }
}
/// Whether a wait on `Space::change` ends on a kill (`End`, for normal calls) or stays until the
/// in-progress change finishes (`Stay`, only for the kernel's leaving/`Sole` helpers).
#[derive(Clone, Copy)]
pub(crate) enum OnKill {
    End,
    Stay,
}
impl OnKill {
    /// What it says as it stands in line for memory: nobody can do without a page that a program uses. A thread that stays has been killed
    /// already, so a wait that heard that would be over before it began, and its last word lost.
    fn need(self) -> Need {
        if wrong!(APageCanDoWithout) {
            return Need::CanDoWithout;
        }
        Need::CantDoWithout(match self {
            OnKill::Stay if !wrong!(AStayingThreadGetsNoMemory) => Hears::OnlyAtOnce,
            OnKill::End | OnKill::Stay => Hears::EachKill,
        })
    }
}

/// Proof that the calling thread is leaving its address space (either exiting or the sole thread
/// replacing it in `execve`), so a wait on `Space::change` stays until an in-progress change
/// finishes even after a kill. It cannot leave the thread and cannot be constructed in safe code.
#[derive(Clone, Copy)]
pub struct Staying<'a> {
    _here: core::marker::PhantomData<(&'a (), *mut ())>,
}
impl Staying<'_> {
    /// # Safety
    /// Only constructed by `carrick-kernel` from an `Exiting` thread or a `Sole` proof.
    pub unsafe fn new() -> Self {
        Staying {
            _here: core::marker::PhantomData,
        }
    }
}

#[derive(Clone, Copy)]
struct PageWant {
    va: UserVa,
    access: Access,
    on_kill: OnKill,
}

impl<S: Sys> Space<S> {
    /// An empty one that is no container's, for a test.
    pub fn new(at: &mut At<'_, Top>) -> Result<Ref<Space<S>>, TakeError> {
        Space::with_notes(at, None, None)
    }
    /// An empty one for a program of this container, and for all that ever share it.
    pub fn new_for(at: &mut At<'_, Top>, by: &Ref<Tally<S>>) -> Result<Ref<Space<S>>, TakeError> {
        let by = (!wrong!(ANewMemoryIsNobodys)).then(|| by.clone());
        Space::with_notes(at, None, by)
    }
    fn with_notes<H: MayAllocate>(
        at: &mut At<'_, H>,
        notes: Notes,
        by: Option<Ref<Tally<S>>>,
    ) -> Result<Ref<Space<S>>, TakeError> {
        let memory = S::memory();
        let owners = Owners::new(at)?;
        let table = memory.frames.take(at)?;
        // SAFETY: it's zeroed and new, and the space keeps it for as long as the root.
        let root = unsafe { S::A::new_root(table.frame()) };
        // The kernel's half is new.
        S::A::publish_entries();
        // It's large, so it's made where it stays.
        let space = move || Space {
            change: Mutex::new(notes),
            root,
            layout: LayoutLock::new(Tables::new(table)),
            by,
            owners,
            nr: SpaceNr(Nr::new::<S>()),
        };
        let space = Ref::made(at, &memory.spaces, space, |_| ())?;
        space.owners.has_a_space(at);
        Ok(space)
    }
    pub fn number(&self) -> SpaceNr {
        if wrong!(ASpacesAddressIsItsNumber) {
            return SpaceNr(Nr(ptr::from_ref(self).addr() as u64));
        }
        self.nr
    }
    /// Whose the byte at this address is, and what may be done there. `None` if nobody may read it: nothing is mapped, or not for that, or
    /// what is mapped ends before.
    ///
    /// It looks at the list of mappings and, for a private file mapping, whether this space already has its own RAM page there. If another
    /// thread changes what is mapped, the answer may be old at once.
    pub fn whose<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
    ) -> Option<(Whose, Rights)> {
        self.layout.read(at, me, |layout, _| layout.whose(va))
    }
    /// `f` with `len` bytes at `va`, if they lie in one page that is there and may be used so, though this space may have no entry for it.
    /// Otherwise `None`, and nothing has happened. It takes no memory, and waits for no fork.
    ///
    /// Only a shared page may be written like this. One of the program's own could have a second owner since a fork, and may be noted as one
    /// that nobody has used.
    ///
    /// Bare: a count of bytes.
    pub fn with_what_is_there<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (va, len): (UserVa, usize),
        access: Access,
        f: impl FnOnce(&Racy<'_>) -> R,
    ) -> Option<R> {
        if wrong!(AFarewellNeedsAnEntry) {
            return None;
        }
        if wrong!(AMemoryThatEndsIsShut) && self.owners.ends(at) {
            return None;
        }
        let within = index(va.get() % PAGE as u64);
        self.layout.read(at, me, |layout, at| {
            let (start, mapping, _) = layout.allows(va, access)?;
            let before = Pages(index((va.get() - start.get()) / PAGE as u64));
            // The mapping keeps the object, and the object the page. So this needs no count.
            let frame = match &mapping.what {
                Mapped::Shared(source) => source.everybodys_if_there(at, before)?,
                Mapped::Private(_) if access == Access::Read => layout.front.frame_at(va)?,
                Mapped::Private(_) | Mapped::Reserved => return None,
            };
            // SAFETY: the page is there for as long as the list is held, and nobody has a reference to its bytes.
            let bytes = unsafe { Racy::new(S::A::window(frame), PAGE) };
            Some(f(&bytes.part(within, len)?))
        })
    }
    /// The most pages that were here at one time, also if they have gone since. A page counts if a program could reach it without a
    /// fault, whoever else has it too.
    ///
    /// It never waits. If another thread changes something meanwhile, it may miss what that does.
    pub fn most_pages(&self) -> Pages {
        self.layout.counts.most()
    }
    /// As for [`most_pages`](Self::most_pages), but only those that are here now.
    pub fn pages_now(&self) -> Pages {
        self.layout.counts.now()
    }
    /// How large it is: all frames that it holds now, and each page of shared memory that a program has touched here. A page that another space
    /// has too counts for both. An image's page doesn't count, because its frame never comes back.
    ///
    /// **This tells which memory of a container is the largest.** What a container uses is another number, the one that a [`Walk`](crate::Walk)
    /// finds. A page of shared memory is once in that, and here in each memory that has it. So nobody adds these up.
    ///
    /// It never waits, and may be old at once.
    pub fn holds(&self) -> Pages {
        Pages(
            self.holds_unshared()
                .0
                .saturating_add(self.layout.counts.shared().0),
        )
    }
    /// The same without shared memory, which counts where it [is](MemObject::zeros): its pages with those that have no entry, its lists of
    /// them, and its page tables.
    pub(crate) fn holds_unshared(&self) -> Pages {
        if wrong!(OnlyWhatHasAnEntryIsHeld) {
            let counts = &self.layout.counts;
            return Pages(counts.now().0.saturating_add(counts.tables().0));
        }
        self.layout.counts.held()
    }
    /// The container whose programs it's for.
    pub(crate) fn is_for(&self) -> Option<&Ref<Tally<S>>> {
        self.by.as_ref()
    }
    /// One more program has it from now on: a new one, or a child that its parent lends it to. Whoever has only a count on it, such as a
    /// CPU, is no program.
    pub fn is_for_one_more<H: Level>(&self, at: &mut At<'_, H>) {
        self.owners.joins(at)
    }
    /// Whether more than one program has it. That may change as soon as this has answered.
    pub fn others_have_it<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.owners.has_several(at)
    }
    /// Its programs, which outlive it.
    pub fn owners(&self) -> &Ref<Owners<S>> {
        &self.owners
    }
    /// A program has ended and lets go of it. Says who has it now.
    pub fn lets_go<H: Level>(&self, at: &mut At<'_, H>) -> StillHas {
        self.owners.lets_go(at)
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
    ///
    /// Nobody comes here with something that others wait for, such as the turn at a pipe: a long change [gives way](Sys::pauses), and
    /// whoever has the CPU then may compute for ever.
    pub fn change<R, E: From<Killed>>(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        f: impl FnOnce(&mut Mappings<'_, S>, &mut At<'_, ChangeL>) -> Result<R, E>,
    ) -> Result<R, E> {
        self.alone(at, me, f)
    }
    /// The same for whoever only waits until nobody changes anything, or touches one page meanwhile.
    fn alone<H: MayWaitForever, R, E: From<Killed>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        f: impl FnOnce(&mut Mappings<'_, S>, &mut At<'_, ChangeL>) -> Result<R, E>,
    ) -> Result<R, E> {
        self.alone_on_kill(at, me, OnKill::End, f)
    }
    fn alone_on_kill<H: MayWaitForever, R, E: From<Killed>>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        on_kill: OnKill,
        f: impl FnOnce(&mut Mappings<'_, S>, &mut At<'_, ChangeL>) -> Result<R, E>,
    ) -> Result<R, E> {
        if matches!(on_kill, OnKill::Stay) && !wrong!(LeavingWaitsEndOnKill) {
            return self.change.with_prompt(at, me, |notes, at| {
                f(&mut Mappings { space: self, notes }, at)
            });
        }
        let done = self.change.with(at, me, Until::default(), |notes, at| {
            f(&mut Mappings { space: self, notes }, at)
        });
        match done {
            Ok(done) => done,
            Err(Ended::Killed(why)) => Err(why.into()),
            Err(Ended::Attention(_) | Ended::TimedOut) => stop("only a kill ends this wait"),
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
        #[cfg(carrick_planted)]
        let _until_the_end = self.layout.read(at, me, |layout, _| {
            let first = layout.first_in(range).map(|(_, mapping)| mapping.clone());
            first.filter(|_| wrong!(AnObjectWaitsForTheOthers))
        });
        #[cfg(carrick_planted)]
        if wrong!(AForgetKeepsTheLock) && matches!(to, Becomes::Forgotten) {
            self.entries_go(at, me, range)
        }
        let mut old = Shootdown::new(self);
        let done = self.go_on(at, me, range, &mut to, &mut old);
        if flushes_later(&done) {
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
        let (mut left, mut rooms, mut since) = (Some(range), Rooms::none(), Since(Pages(0)));
        while let Some(range) = left {
            let done = self.layout.write(at, me, |layout, at| {
                let alive = if wrong!(AChangeIsDeaf) {
                    Ok(())
                } else {
                    me.word().alive()
                };
                let mut left = alive
                    .map_err(Stops::from)
                    .and_then(|()| self.go_over_piece(at, layout, range, to, &mut rooms, old));
                while wrong!(NobodyComesInBetween)
                    && let Ok(Some(range)) = left
                {
                    left = self.go_over_piece(at, layout, range, to, &mut rooms, old)
                }
                let goes_on = matches!(left, Ok(Some(_)));
                // It ends here, also after a kill. Not before every CPU has flushed: whoever has the list next may be refused by
                // what its CPU remembers, though the entry allows it now.
                let stays_quiet = goes_on || wrong!(ShootdownIsDropped);
                if !stays_quiet && !flushes_later(&left) {
                    old.release(at)
                }
                layout.is_ahead = goes_on && old.has_changes();
                left
            });
            // Nobody waits for this but another change of what is mapped. It goes before the others have a turn: whoever finds no
            // memory waits for what the CPUs give back just then, and not for what a thread has that sleeps.
            let gone = old.flushed();
            if !wrong!(ThePagesWaitForTheOthers) {
                drop(gone)
            }
            match done {
                Ok(behind) => {
                    left = behind;
                    since.comes_to(at, me, range, left)
                }
                Err(Stops::Ends(why)) => return Err(why),
                Err(Stops::Lacks(lacks)) => {
                    let took = if wrong!(AChangeIsRefusedAtOnce) {
                        Err(TakeError::NoMemory)
                    } else {
                        rooms.takes(at, lacks, to)
                    };
                    if let Err(why) = took {
                        me.word().alive()?;
                        return Err(why.into());
                    }
                }
            }
        }
        Ok(())
    }
    /// The first piece of `range`. Returns what is behind it.
    ///
    /// If pages go, every CPU knows when it returns, because a page table may be needed again as soon as the list is let go. Of
    /// a right they hear only at the end, once for all pieces. Until then it's as if the change was still to come, and
    /// whoever wants to use the new right already waits for the end (DESIGN.md D7).
    fn go_over_piece(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        range: VaRange,
        to: &mut Becomes<'_, S>,
        rooms: &mut Rooms<S>,
        old: &mut Shootdown<'_, S>,
    ) -> Result<Option<VaRange>, Stops<MapError>> {
        let now = layout.piece(range, to);
        let piece = now.range;
        let left = behind(range, piece.pages);
        if !rooms.is_ready {
            let places = layout.lacks(range, piece, to);
            rooms.gets_ready(at, places, layout.lacks_lists(range, to))?;
            let owned = self.own_lists(layout, range, to, rooms);
            let goes_on = to.does_without_lists() || wrong!(ARefusedListIsNoReason);
            if owned.is_err() && !goes_on {
                return Err(Stops::Ends(MapError::NoMemory));
            }
        }
        // Where it stops, if it can't go on.
        let mut stops = None;
        match to {
            Becomes::Free | Becomes::Empty => {
                self.take_out(at, layout, now, rooms, old);
                if !wrong!(BlocksStay) {
                    self.give_back(at, layout, piece, old);
                    if !now.is_whole && rooms.has_taken {
                        self.give_back_empty(at, layout, piece, left, old)
                    }
                }
            }
            Becomes::Forgotten => self.forget_piece(at, layout, now, left, rooms, old),
            Becomes::New(new) => {
                self.take_out(at, layout, now, rooms, old);
                if now.is_whole {
                    self.give_back(at, layout, piece, old)
                } else if rooms.has_taken && !wrong!(BlocksStayUnderANewMapping) {
                    self.give_back_empty(at, layout, piece, left, old)
                }
                if cfg!(debug_assertions) {
                    layout.front.has_nothing_in(piece)
                }
                let this = new.cut(Pages(0), piece.pages);
                let done = if wrong!(TheRestBeginsAnew) {
                    Pages(0)
                } else {
                    piece.pages
                };
                *new = new.cut(done, left.map_or(Pages(0), |left| left.pages));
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
                    next = self.change_first(layout, piece, new, rooms, old)
                }
            }
        }
        // Not between two pieces: a new mapping would become one there with what it takes the place of.
        if stops.is_some() || left.is_none() || wrong!(EachPieceJoins) {
            layout.join(stops.unwrap_or(piece.end()), rooms)
        }
        let flushes = match to {
            Becomes::Free | Becomes::Empty | Becomes::Forgotten | Becomes::New(_) => {
                !wrong!(ShootdownIsDropped)
            }
            Becomes::Other(_) => wrong!(EachPieceFlushes),
        };
        if matches!(to, Becomes::Forgotten) && wrong!(AForgetDoesntFlush) {
            old.pretend()
        }
        if wrong!(WhatNobodyTouchedIsFlushed) && matches!(to, Becomes::Free) {
            old.flushes(piece)
        }
        if flushes {
            old.release(at)
        }
        match stops {
            Some(_) => Err(Stops::Ends(MapError::Refused)),
            None => Ok(left),
        }
    }
    /// The pages of a piece go, and its mappings stay. `left` is what is behind it.
    fn forget_piece(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        now: Piece,
        left: Option<VaRange>,
        rooms: &mut Rooms<S>,
        old: &mut Shootdown<'_, S>,
    ) {
        self.pages_go(at, layout, now, rooms, old);
        if now.is_whole {
            let _ = self.block_goes(at, layout, BlockNr::of(now.range.start), old);
        } else if rooms.has_taken && !wrong!(ForgottenBlocksStay) {
            self.give_back_empty(at, layout, now.range, left, old)
        }
    }
    /// The first mapping in `piece` becomes as `new` says, as far as it is in there. Returns what is behind it.
    fn change_first(
        &self,
        layout: &mut Layout<S>,
        piece: VaRange,
        new: Allowed,
        rooms: &mut Rooms<S>,
        old: &mut Shootdown<'_, S>,
    ) -> Option<VaRange> {
        let taken = layout.take_from(piece, rooms);
        let (start, mut mapping) = must(taken, "its first page is mapped");
        layout.change_rights(start, &mapping, new.rights, old);
        (mapping.rights, mapping.mark) = (new.rights, new.mark);
        let next = behind(piece, mapping.pages);
        layout.put(rooms, start, mapping);
        next
    }
    /// All that is mapped in this piece goes, and [all pages](Space::pages_go) there too.
    fn take_out(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        piece: Piece,
        rooms: &mut Rooms<S>,
        old: &mut Shootdown<'_, S>,
    ) {
        if wrong!(WhatStayedIsSeenAgain) && layout.first_in(piece.range).is_none() {
            return;
        }
        let goes_first = wrong!(AFileGoesBeforeTheFlush);
        if !goes_first {
            self.pages_go(at, layout, piece, rooms, old)
        }
        while let Some((_, mapping)) = layout.take_from(piece.range, rooms) {
            // Only the file keeps its pages, and only the mapping keeps the file.
            if mapping.what.file().is_some() && !goes_first {
                old.keep_mapping(at, mapping)
            }
        }
        if goes_first {
            self.pages_go(at, layout, piece, rooms, old)
        }
    }
    /// The blocks that lose pages in all of `range`, and stay, get lists of their own, as far as there are some. All that is mapped is
    /// still there, so [each page that is about to go](Layout::own) is counted once more.
    ///
    /// It's before the first piece, because a page may have as many owners as it may. Then nothing has changed.
    fn own_lists(
        &self,
        layout: &mut Layout<S>,
        range: VaRange,
        to: &Becomes<'_, S>,
        rooms: &mut Rooms<S>,
    ) -> Result<(), NoMemory> {
        let blocks = layout.needs_lists(range, to).into_iter().flatten();
        for (nr, list) in blocks.zip(rooms.lists.iter_mut().filter_map(Option::take)) {
            self.own_list(layout, nr, list)?
        }
        Ok(())
    }
    /// All pages in this piece go, also those that no mapping has reached for a while. Those of a block that goes whole stay in
    /// its list, for [`block_goes`](Space::block_goes).
    fn pages_go(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        piece: Piece,
        rooms: &mut Rooms<S>,
        old: &mut Shootdown<'_, S>,
    ) {
        let Piece { range, is_whole } = piece;
        let mut turns = Turns(Some(range), AT_ONCE);
        let mut left_behind_alone = false;
        while let Some(turn) = turns.next(&layout.front) {
            layout.change_turn(turn, To::Gone, old);
            if !is_whole && !wrong!(HeapKeepsOldBytes) {
                match layout.front.take_out(turn, old) {
                    Taken::Nothing | Taken::LeftBehindShared => {}
                    Taken::Took => rooms.has_taken = true,
                    Taken::LeftBehindAlone => left_behind_alone = true,
                }
            }
        }
        if left_behind_alone {
            S::memory().frames.more_unused(at)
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
            let _ = self.block_goes(at, layout, nr, old);
        }
    }
    /// Gives back blocks in `range` whose list has no page left, even when an untouched mapping still reaches into
    /// them. The first touch brings another one, as at a place that nobody has used. Whoever looks waits until the
    /// last piece in a block, with nothing `left` behind it there, so each is looked at once.
    fn give_back_empty(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        range: VaRange,
        left: Option<VaRange>,
        old: &mut Shootdown<'_, S>,
    ) {
        let mut next = BlockNr::of(range.start);
        while let Some(nr) = layout.front.block_from(next) {
            if nr.start().get() >= range.end() {
                break;
            }
            next = nr.next();
            let goes_on = left.is_some_and(|left| BlockNr::of(left.start) == nr);
            if !goes_on {
                let _ = self.give_back_if_empty(at, layout, nr, old);
            }
        }
    }
    /// The one place that removes an empty block (list frame and page tables), unless an active move needs the
    /// prepared destination block to stay. Returns how many frames went back.
    fn give_back_if_empty(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        nr: BlockNr,
        old: &mut Shootdown<'_, S>,
    ) -> Pages {
        if layout.moves.is_some_and(|moves| moves.keeps_empty(nr)) {
            return Pages(0);
        }
        if !layout.front.is_empty(nr) || wrong!(EmptyBlocksStay) {
            return Pages(0);
        }
        self.block_goes(at, layout, nr, old)
    }
    /// With its list, and with the page tables that nobody needs then. Returns how many frames went back.
    fn block_goes(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        nr: BlockNr,
        old: &mut Shootdown<'_, S>,
    ) -> Pages {
        let (list, tables) = layout.front.remove(nr);
        let list_goes = usize::from(!list.is_shared());
        let tables = layout.tables_go(at, nr, tables, old);
        old.keep(list);
        Pages(list_goes + tables.0)
    }
    /// For the mistakes: all entries for these pages go in one hold of the list. Nothing else is wrong with it.
    #[cfg(carrick_planted)]
    fn entries_go(&self, at: &mut At<'_, ChangeL>, me: &Current<'_, S>, range: VaRange) {
        let mut old = Shootdown::new(self);
        self.layout.write(at, me, |layout, at| {
            let mut turns = Turns(Some(range), AT_ONCE);
            while let Some(turn) = turns.next(&layout.front) {
                layout.change_turn(turn, To::Gone, &mut old)
            }
            old.release(at)
        })
    }
    /// What is mapped in `moves.from`, a part of one mapping, is at `moves.to` from now on, with its pages.
    ///
    /// Until the first page moves it can fail, and a kill stops it. Then the old place is as it was, and at the new one there is
    /// nothing any more. After that it goes on to its end: it needs no memory, and one half here and the other there would help
    /// nobody. Between two blocks it lets go of the list.
    fn relocate(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        moves: Moves,
        leaves: Leaves,
    ) -> Result<(), MapError> {
        self.layout.write(at, me, |layout, _| {
            let is_there = layout.all_one(moves.from);
            layout.moves = Some(moves).filter(|_| is_there);
            is_there.then_some(()).ok_or(MapError::Refused)
        })?;
        match self.make_ready(at, me, &moves, leaves) {
            Ok(rooms) => {
                #[cfg(carrick_planted)]
                if wrong!(AMoveKeepsTheLock) {
                    self.entries_go(at, me, moves.from)
                }
                // With this mistake they have all gone already.
                if !wrong!(AMoveBeginsTooEarly) {
                    self.move_pages(at, me, &moves, moves.from)
                }
                self.arrive(at, me, moves, leaves, rooms);
                Ok(())
            }
            Err(why) => {
                self.give_up(at, me, &moves);
                Err(why)
            }
        }
    }
    /// All that can fail of a move. When it returns, nothing is at the new place, and each page can go there without memory: its
    /// new block is there, and no other space has the lists that it leaves and comes to. Nobody else brings a page or a fork
    /// meanwhile. So it stays like that.
    fn make_ready(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        moves: &Moves,
        leaves: Leaves,
    ) -> Result<Rooms<S>, MapError> {
        let what = if wrong!(AMoveMeetsWhatWasThere) {
            Becomes::Free
        } else {
            Becomes::Empty
        };
        self.go_over(at, me, moves.to, what)?;
        let places = self.layout.read(at, me, |layout, _| {
            let is_cut = leaves == Leaves::Nothing && layout.cuts(moves.from) == [true, true];
            1 + usize::from(is_cut)
        });
        let rooms = Rooms::of_places(at, places)?;
        let (mut room, mut list, mut since) = (None, None, Since(Pages(0)));
        let mut next = Some(moves.from);
        while let Some(left) = next {
            if !wrong!(AMoveIsDeaf) {
                me.word().alive()?
            }
            let ready = self.layout.write(at, me, |layout, _| {
                self.make_step_ready(layout, moves, left, &mut room, &mut list)
            });
            match ready {
                Ok(behind) => {
                    next = behind;
                    #[cfg(carrick_planted)]
                    if wrong!(AMoveBeginsTooEarly) {
                        let end = behind.map_or(moves.from.end(), |behind| behind.start.get());
                        self.move_pages(at, me, moves, VaRange::up_to(left.start, end))
                    }
                    if !wrong!(AMoveGetsReadyInOneGo) {
                        since.comes_to(at, me, left, behind)
                    }
                }
                Err(NotReady::NoMemory) => return Err(MapError::NoMemory),
                Err(NotReady::Lacks { room: lacks_room }) => {
                    if lacks_room && room.is_none() {
                        room = Some(Vacant::new(at)?)
                    }
                    if list.is_none() {
                        list = Some(List::new(S::memory().frames.take(at)?))
                    }
                }
            }
        }
        Ok(rooms)
    }
    /// For the first step of what is `left` that needs anything. Returns what comes after it.
    fn make_step_ready(
        &self,
        layout: &mut Layout<S>,
        moves: &Moves,
        left: VaRange,
        room: &mut Option<BlockRoom<S>>,
        list: &mut Option<List<S>>,
    ) -> Result<Option<VaRange>, NotReady> {
        if let Some(now) = &mut layout.moves {
            now.stage = MoveStage::Preparing;
        }
        let left = moves.behind_whole_blocks(left);
        let Some(step) = left.and_then(|left| moves.step(left, &layout.front)) else {
            return Ok(None);
        };
        let mut pages = layout.front.slots(step.from).iter();
        if pages.all(|page| page.frame().is_none()) {
            return Ok(step.left);
        }
        for part in [step.from, step.to] {
            let nr = BlockNr::of(part.start);
            let is_there = layout.front.blocks.get(&nr).is_some();
            if is_there && !layout.front.is_shared(nr) {
                continue;
            }
            let lacks = NotReady::Lacks { room: !is_there };
            if is_there {
                self.own_list(layout, nr, list.take().ok_or(lacks)?)?;
                continue;
            }
            if list.is_none() || room.is_none() {
                return Err(lacks);
            }
            if let Some((room, list)) = room.take().zip(list.take()) {
                layout.front.add(nr, room, Block::new(list))
            }
        }
        Ok(step.left)
    }
    /// Nothing can fail here. A page table that is missing at the new place, and for which there is no memory, comes with the first
    /// touch.
    fn move_pages(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        moves: &Moves,
        pages: VaRange,
    ) {
        let mut old = Shootdown::new(self);
        let mut spare = Some(Spare::none());
        let mut since = Since(Pages(0));
        let mut next = Some(pages);
        while let Some(left) = next {
            if wrong!(AKillHalvesAMove) && me.word().alive().is_err() {
                return;
            }
            let moved = self.layout.write(at, me, |layout, at| {
                let mut moved = self.move_step(at, layout, moves, left, &mut spare, &mut old);
                // A step that lacks a page table hasn't moved anything. It comes again, after that has come.
                while let Ok(Some(left)) = moved
                    && wrong!(AMoveKeepsTheList)
                    && let Ok(after) = self.move_step(at, layout, moves, left, &mut spare, &mut old)
                {
                    moved = Ok(after)
                }
                moved
            });
            match moved {
                Ok(behind) => {
                    next = behind;
                    if !wrong!(AMoveKeepsItsCpu) {
                        since.comes_to(at, me, left, behind)
                    }
                }
                Err(missing) => {
                    let mut tables = spare.take();
                    let took = tables
                        .as_mut()
                        .map(|tables| tables.fill(at, missing, Need::CanDoWithout));
                    spare = tables.filter(|_| matches!(took, Some(Ok(()))))
                }
            }
        }
    }
    /// The first step of what is `left`. Returns what comes after it, or how many page tables it lacks. Then nothing has changed.
    fn move_step(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        moves: &Moves,
        left: VaRange,
        spare: &mut Option<Spare<S>>,
        old: &mut Shootdown<'_, S>,
    ) -> Result<Option<VaRange>, Missing> {
        let Some(step) = moves.step(left, &layout.front) else {
            return Ok(None);
        };
        // A file's pages have only entries. Those don't move: they go, and the next touch at the new place brings them there.
        let from = BlockNr::of(step.from.start);
        if must(layout.front.blocks.get(&from), NO_SLOT).names.files() > Pages(0) {
            let mut turns = Turns(Some(step.from), AT_ONCE);
            while let Some(turn) = turns.next(&layout.front) {
                layout.change_turn(turn, To::Gone, old)
            }
            old.release(at)
        }
        if !wrong!(AMoveTablesAnEmptySlice)
            && layout
                .front
                .slots(step.from)
                .iter()
                .all(|page| page.frame().is_none())
        {
            return Ok(step.left);
        }
        let part = layout.goes_on_from(step.from.start, step.to.pages);
        let places = [step.from, step.to].map(|part| part.start);
        let [old_table, new_table] = places.map(|va| layout.tables.look(va).err());
        // Where there is no page table, as in a new child, no page has an entry, and none gets one.
        let rights = part.rights.filter(|_| old_table.is_none());
        if let (Some(_), Some(missing), Some(spare)) = (rights, new_table, &spare)
            && !spare.covers(missing)
        {
            return Err(missing);
        }
        let mut turns = Turns(Some(step.from), AT_ONCE);
        while let Some(turn) = turns.next(&layout.front) {
            layout.change_turn(turn, To::Gone, old)
        }
        if layout.front.has_unused(step.from) && !wrong!(NobodyHearsOfAMove) {
            S::memory().frames.more_unused(at)
        }
        if let Some(now) = &mut layout.moves {
            now.stage = MoveStage::Moving;
        }
        let nr = BlockNr::of(step.from.start);
        if layout.front.moves(&step, |nr| moves.comes_to(nr)) {
            let tables = layout.front.tables_without(nr);
            let _ = layout.tables_go(at, nr, tables, old);
        }
        if wrong!(AMoveForgetsTheFlush) {
            old.pretend()
        } else {
            old.release(at)
        }
        if let Some(rights) = rights.filter(|_| !wrong!(AMoveDropsTheEntries)) {
            layout.show(step.to.start, &part, rights, spare.as_mut())
        }
        Ok(step.left)
    }
    /// All pages are at the new place, and now the mapping is too.
    fn arrive(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        moves: Moves,
        leaves: Leaves,
        mut rooms: Rooms<S>,
    ) {
        let Moves { from, to, .. } = moves;
        let mut old = Shootdown::new(self);
        self.layout.write(at, me, |layout, at| {
            let new = layout.goes_on_from(from.start, to.pages);
            if leaves == Leaves::Nothing {
                layout.take_from(from, &mut rooms);
                if wrong!(ABlockGoesWithTheOldMapping) {
                    self.give_back(at, layout, from, &mut old)
                }
            }
            layout.put(&mut rooms, to.start, new);
            layout.join(to.end(), &mut rooms);
            layout.moves = None;
            // A step gives back each block that it empties. What is left are those with a page that [no mapping had
            // reached](Rooms::lists) before, or destination blocks prepared for unused pages reclaimed during
            // `make_ready`. Not before that: the new place may be in the same block as the old one.
            if !wrong!(AMoveLeavesItsBlocks) {
                self.give_back(at, layout, from, &mut old);
                self.give_back_empty(at, layout, from, None, &mut old);
            }
            self.give_back_empty(at, layout, to, None, &mut old);
            old.release(at)
        })
    }
    /// There was no memory for a move, or a kill came. What was brought to the new place goes again.
    fn give_up(&self, at: &mut At<'_, ChangeL>, me: &Current<'_, S>, moves: &Moves) {
        let mut old = Shootdown::new(self);
        let mut left = Turns(Some(moves.to), SLOTS);
        let mut since = Since(Pages(0));
        while self.layout.write(at, me, |layout, at| {
            let Some(part) = left.next(&layout.front) else {
                layout.moves = None;
                return false;
            };
            let nr = BlockNr::of(part.start);
            if layout.front.is_empty(nr) && !wrong!(GivingUpLeavesItsBlocks) {
                let _ = self.block_goes(at, layout, nr, &mut old);
            }
            old.release(at);
            true
        }) {
            if !wrong!(GivingUpKeepsItsCpu) {
                since.goes_on(at, me, Pages(SLOTS))
            }
        }
    }
    /// A copy for a new process. Its page tables are empty.
    ///
    /// Both have each page from now on, until one of them writes to it. So first of all no CPU may write to any
    /// through an old entry, and only then does the new space count them. Memory can't run out after the first entry
    /// has changed, so without memory no program sees a difference here. A kill can come at any time, and is noticed within
    /// `AT_ONCE` pages. Then some pages have lost the right to write, and get it back at the next write.
    ///
    /// No page that maybe nobody has used gets a second owner. Those that are still zeros go back first, and they may have gone even if
    /// the fork finds no memory or is killed. The next touch brings them again: `space/unused.rs`.
    ///
    /// Many mappings or pages take several pieces. In between it lets go of the list, and [gives way](Sys::pauses). The child still
    /// sees what was there at one moment, as on Linux: whoever writes meanwhile either still may, and then the child sees that too, or
    /// waits until the fork is over. So it never sees a write without those that came before.
    ///
    /// `goes` hears of each mapping once. If one goes [otherwise](Goes::As), it's asked about mappings of the copy too. So it has to say the
    /// same of them, and mustn't change anything.
    pub fn duplicate(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        goes: impl FnMut(&Part) -> Goes,
    ) -> Result<Ref<Space<S>>, NoFork> {
        self.duplicate_with(at, me, goes, |_| ())
    }
    /// As [`duplicate`](Space::duplicate), and also runs `beside` inside the same hold of
    /// [`Space::change`](Space::change) once the memory has been copied, so personality state
    /// tied to the memory sees the exact same moment as the copied mappings and pages.
    /// `beside` runs at [`Drain`], so it cannot sleep, allocate, or fail.
    pub fn duplicate_with(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        mut goes: impl FnMut(&Part) -> Goes,
        beside: impl FnOnce(&mut At<'_, Drain>),
    ) -> Result<Ref<Space<S>>, NoFork> {
        if wrong!(ForksGoTogether) {
            let (space, _) = self.copy(&mut at.lend(), me, None, goes)?;
            S::after_copy();
            beside(&mut at.lend());
            return Ok(space);
        }
        let (space, otherwise) = self.change(at, me, |ours, at| {
            let done = self.copy(at, me, *ours.notes, &mut goes)?;
            S::after_copy();
            beside(&mut at.lend());
            Ok::<_, NoFork>(done)
        })?;
        if let Some(range) = otherwise {
            space.becomes_otherwise(at, me, range, goes)?
        }
        Ok(space)
    }
    /// A copy that nobody else has yet lets go of all pages that it has [too much](Goes::As), and its mappings get their marks. Its parent
    /// goes on meanwhile.
    ///
    /// The copy has had them for a moment, because pages are shared by the block, and others of the same block may stay.
    #[inline(never)]
    fn becomes_otherwise(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        range: VaRange,
        mut goes: impl FnMut(&Part) -> Goes,
    ) -> Result<(), NoFork> {
        let done = self.change(at, me, |all, at| {
            all.each_in(at, me, range, |all, at, part| {
                if let Goes::As(mark, pages) = goes(part) {
                    if pages == ItsPages::StayHere && !wrong!(ACopyKeepsAllPages) {
                        all.forget(at, me, part.range)?
                    }
                    let rights = part.rights;
                    let says = |_: &Part| Some(Allowed { rights, mark });
                    if mark != part.mark {
                        all.protect(at, me, part.range, says)?
                    }
                }
                Ok(ControlFlow::Continue(()))
            })
        });
        done.map_err(|why| match why {
            MapError::NoMemory => NoFork::NoMemory,
            MapError::Killed(why) => NoFork::Killed(why),
            MapError::Refused => stop("these mappings are there"),
        })
    }
    fn copy(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        notes: Notes,
        goes: impl FnMut(&Part) -> Goes,
    ) -> Result<(Ref<Space<S>>, Option<VaRange>), NoFork> {
        let notes = notes.filter(|_| !wrong!(ACopyHasNoNotes));
        let new = Space::with_notes(at, notes, self.by.clone())?;
        #[cfg(carrick_planted)]
        if wrong!(AForkSettlesTooEarly) {
            self.gives_back_unused(at, me, &mut Pages(0))?
        }
        let theirs = self.share_all(at, me, goes)?;
        let Theirs {
            otherwise,
            mappings,
            front,
            has_copies,
        } = theirs;
        new.layout.write(at, me, |layout, _| {
            (layout.mappings, layout.front) = (mappings, front);
            if wrong!(AChildHoldsNothing) {
                layout.front.named = Named::NOTHING
            }
        });
        if has_copies && !wrong!(AChildAsksNoFile) {
            new.asks_its_files(at, me)
        }
        Ok((new, otherwise))
    }
    /// The mappings for a new space, which has all our pages too.
    fn share_all(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        goes: impl FnMut(&Part) -> Goes,
    ) -> Result<Theirs<S>, NoFork> {
        let mut old = Shootdown::new(self);
        let mut half = Half {
            theirs: Theirs {
                otherwise: None,
                mappings: Map::new(),
                front: Front::new(),
                has_copies: false,
            },
            next: Some(Next::FIRST),
            goes,
            room: None,
            block_room: None,
            list: None,
        };
        // The list is let go while the CPUs still flush.
        let flushes_alone = [wrong!(AForkFlushesAlone), wrong!(ForksGoTogether)].contains(&true);
        #[cfg(carrick_planted)]
        if wrong!(ForkLowersFirst) {
            self.lowers_first(at, me, &mut old)?
        }
        let mut failed = None;
        loop {
            let mut lacks = None;
            let is_over = self.layout.write(at, me, |layout, at| {
                layout.is_forking = true;
                if failed.is_none() {
                    match self.copies_on(at, me, layout, &mut half, &mut old) {
                        Ok(()) if half.next.is_some() => return false,
                        Ok(()) => (),
                        Err(Stops::Lacks(what)) => {
                            lacks = Some(what);
                            if wrong!(AForkThatLooksSaysNothing) {
                                layout.is_forking = false
                            }
                            return false;
                        }
                        Err(Stops::Ends(why)) => failed = Some(why),
                    }
                    // It ends here, also after a kill. Not before every CPU knows of the entries that did change. A second fork
                    // would find nothing to flush, and share pages that a CPU may still write to. And whoever touched a new page
                    // would bring a block that the child hasn't got.
                    if wrong!(ForkDoesntFlush) {
                        old.pretend()
                    } else if !flushes_alone {
                        old.release(at)
                    }
                }
                // If there is no child, nobody else has our lists any more once it's over. Some of our entries may still allow a
                // write, and whoever has the list next may bring a page beside them.
                let is_over = failed.is_none()
                    || wrong!(AFailedForkKeepsTheLists)
                    || half
                        .theirs
                        .front
                        .lets_go(if wrong!(AFailedForkGoesInOneHold) {
                            usize::MAX
                        } else {
                            IN_ONE_PIECE
                        });
                let never = failed.is_some() && wrong!(AFailedForkIsNeverOver);
                layout.is_forking = never || !(is_over || wrong!(AFailedForkIsOverEarly));
                is_over
            });
            if is_over {
                break;
            }
            // Somebody may have to look through this very space, so it's here and not in the hold. Then the fork goes on where it was.
            if let Some(lacks) = lacks
                && (wrong!(AForkIsRefusedAtOnce) || half.takes(at, lacks).is_err())
            {
                // Only a test wants that. Somebody else ends the process just before this thread can say why there is no child.
                while S::stays_for_a_kill() && me.word().alive().is_ok() {
                    gives_way(at, me)
                }
                failed = Some(goes_on(me).map_or_else(NoFork::Killed, |()| NoFork::NoMemory))
            }
            // Not if it has failed: then it ends first.
            if failed.is_none() && !wrong!(AForkKeepsItsCpu) {
                S::in_fork();
                #[cfg(carrick_planted)]
                if wrong!(AForkTakesAPipesTurn) {
                    S::memory().later.wait_for_pipe_turn(at, me);
                }
                gives_way(at, me)
            }
        }
        if flushes_alone {
            old.release(at)
        }
        // What is left of a child that doesn't come is its mappings, and nobody waits for the list any more while those go.
        failed.map_or(Ok(half.theirs), Err)
    }
    /// No entry allows a write any more, and nobody has any memory for a child yet.
    #[cfg(carrick_planted)]
    fn lowers_first(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        old: &mut Shootdown<'_, S>,
    ) -> Result<(), Killed> {
        self.layout.write(at, me, |layout, at| {
            let mut next = BlockNr(0);
            while let Some(nr) = layout.front.block_from(next) {
                layout.freeze(me, nr, old)?;
                next = nr.next()
            }
            old.release(at);
            Ok(())
        })
    }
    /// One piece of a fork, which goes in one hold of the list. It has [`IN_ONE_PIECE`] steps, and none takes much more than a
    /// µs: a mapping, a list or a turn of entries.
    ///
    /// Nobody may write to any page once `old` is released. It has to be, also after a kill.
    fn copies_on(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        ours: &mut Layout<S>,
        half: &mut Half<S, impl FnMut(&Part) -> Goes>,
        old: &mut Shootdown<'_, S>,
    ) -> Result<(), Stops<NoFork>> {
        let mut steps = 0;
        while let Some(next) = half.next
            && (steps < IN_ONE_PIECE || wrong!(AForkIsOnePiece))
        {
            goes_on(me)?;
            steps += 1;
            let theirs = &mut half.theirs;
            let goes_to = match next {
                Next::Mapping(from) => {
                    let mapping = from.and_then(|from| ours.mappings.starting_at(&from));
                    match mapping {
                        Some((&start, mapping)) => {
                            // Before `goes`, because this step may come again, and that hears of each mapping once.
                            let place = match half.room.take() {
                                Some(place) => place,
                                None => Vacant::at_once(at).map_err(Lacks::Mapping)?,
                            };
                            let goes = match (half.goes)(&mapping.part(start)) {
                                Goes::NoMemory => return Err(Stops::Ends(NoFork::NoMemory)),
                                Goes::Too => true,
                                Goes::StaysHere => wrong!(ACopyHasEveryMapping),
                                Goes::As(..) => {
                                    let end = end_of(start, mapping.pages);
                                    let first = theirs.otherwise.map_or(start, |all| all.start);
                                    theirs.otherwise = Some(VaRange::up_to(first, end));
                                    true
                                }
                            };
                            let counts = goes || !wrong!(AForkPassesOverItsOwn);
                            theirs.has_copies |= counts && mapping.what.has_copies();
                            if goes {
                                theirs.mappings.insert(place, start, mapping.clone());
                            }
                            let end = end_of(start, mapping.pages);
                            Some(Next::Mapping(UserVa::new(end)))
                        }
                        None => None,
                    }
                }
                Next::List(from) => match ours.front.block_from(from) {
                    Some(nr) if !wrong!(ChildGetsEmptyPages) => {
                        let goes = first_mapped(&theirs.mappings, nr.range()).is_some();
                        let mut next = nr.next();
                        if goes || wrong!(ACopyHasEveryBlock) {
                            let (more, then) = {
                                let rooms = (&mut half.block_room, &mut half.list);
                                self.copy_block(at, ours, theirs, rooms, nr)?
                            };
                            steps += more;
                            next = then;
                        } else {
                            ours.front.isnt_counted(nr)
                        }
                        if wrong!(AChildMissesABlock) {
                            next = next.next()
                        }
                        Some(Next::List(next))
                    }
                    _ => None,
                },
                Next::Rights(from) => match ours.front.block_from(from) {
                    Some(nr) => {
                        steps += ours.freeze(me, nr, old)?;
                        Some(Next::Rights(nr.next()))
                    }
                    None => None,
                },
                Next::Look(from) => match ours.front.block_from(from) {
                    Some(nr) => {
                        for turn in nr.turns() {
                            goes_on(me)?;
                            steps += 1;
                            ours.audit(turn)
                        }
                        Some(Next::Look(nr.next()))
                    }
                    None => None,
                },
            };
            half.next = goes_to.or_else(|| next.stage_behind())
        }
        Ok(())
    }
    /// Shares block `nr` into `theirs` if settled (keeping `MARKED` and `left_behind` for a shared marked block),
    /// or settles one `unused` / unshared `left_behind` turn first. Returns `(steps, next_block)`.
    ///
    /// Bare: a count of steps.
    #[inline(never)]
    fn copy_block(
        &self,
        at: &mut At<'_, LayoutL>,
        ours: &mut Layout<S>,
        theirs: &mut Theirs<S>,
        (block_room, list): (&mut Option<BlockRoom<S>>, &mut Option<List<S>>),
        nr: BlockNr,
    ) -> Result<(usize, BlockNr), Stops<NoFork>> {
        let block = must(ours.front.blocks.get(&nr), NO_SLOT);
        // A look at 512 places, if somebody has written there since the last fork, or if pages have come or gone.
        let steps = if block.known().is_some() {
            0
        } else {
            SLOTS / AT_ONCE
        };
        let has_copies = theirs.has_copies && ours.has_copies_in(block, nr);
        if has_copies && !wrong!(AChildSharesCopiesOfAFile) {
            if block.settled().is_none() {
                return Ok((self.settles_one(at, ours, nr), nr));
            }
            let place = match block_room.take() {
                Some(place) => place,
                None => Vacant::at_once(at).map_err(Lacks::List)?,
            };
            let new = match list.take() {
                Some(list) => list,
                None => match S::memory().frames.take_at_once(at) {
                    Ok(frame) => List::new(frame),
                    Err(why) => {
                        *block_room = Some(place);
                        return Err(Lacks::Copies(why).into());
                    }
                },
            };
            theirs
                .owns(block, nr, place, new)
                .map_err(|why| Stops::Ends(why.into()))?;
            return Ok((steps + SLOTS / AT_ONCE, nr.next()));
        }
        let ready = block.settled().is_some()
            && (!block.has_any_left_behind()
                || block.list.is_shared()
                || wrong!(AForkSharesUnsharedLeftBehind));
        if ready {
            let place = match block_room.take() {
                Some(place) => place,
                None => Vacant::at_once(at).map_err(Lacks::List)?,
            };
            let names = block.names_now();
            let shared = if block.has_any_left_behind() && !wrong!(AForkSharesUnsharedLeftBehind) {
                block.share_if_shared()
            } else {
                let list = List::share(&must(block.settled(), TWO_OWNERS));
                list.map(|list| Some(Block::with(list, names)))
            };
            if let Ok(Some(shared)) = shared {
                // Nothing comes into the list or leaves it while both have it.
                must(ours.front.blocks.get_mut(&nr), NO_SLOT)
                    .names
                    .now_has(names);
                theirs.front.add(nr, place, shared);
                return Ok((steps, nr.next()));
            }
            *block_room = Some(place);
            // If the list has as many owners as it may, there is no child.
            if let Err(why) = shared {
                return Err(Stops::Ends(why.into()));
            }
        }
        Ok((self.settles_one(at, ours, nr), nr))
    }
    /// This space gets a list of its own for the block, and a test build looks at every entry there once more. If it's refused, nothing
    /// has changed.
    fn own_list(&self, layout: &mut Layout<S>, nr: BlockNr, list: List<S>) -> Result<(), NoMemory> {
        layout.own(nr, list)?;
        if cfg!(debug_assertions) {
            nr.turns().for_each(|turn| layout.audit(turn))
        }
        Ok(())
    }
    /// After a CPU has refused this access: makes it possible, or says why it can't be.
    ///
    /// If it brought a page of an image, the host hears that more of them will be wanted soon. By then this has let go of
    /// everything.
    ///
    /// Whoever counts the refusal as a fault counts a [`Refusal::OldEntry`] too, and nobody else does.
    pub fn resolve(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
    ) -> Result<Refusal, TouchError> {
        #[cfg(carrick_planted)]
        let _page = OnePage::<S>::begins();
        let mut has = Supplies::none(self.need(OnKill::End));
        let want = PageWant {
            va,
            access,
            on_kill: OnKill::End,
        };
        let done = self.with_page_and(at, me, want, |_| {}, &mut has);
        let from = has.from.take();
        let was_right = has.was_right && !wrong!(AStaleRefusalIsNew);
        let refusal = if was_right || wrong!(EachRefusalIsStale) {
            Refusal::OldEntry
        } else {
            Refusal::Repaired
        };
        has.give_back(at);
        if let Some(from) = from {
            S::memory().wanted_soon(at, from.start())
        }
        done.map(|()| refusal)
    }
    /// Brings this page before anybody touches it, as [`resolve`](Space::resolve) does after a touch. But the program goes on without
    /// it too: if there is no memory, that's the answer, and nobody ends for it. And the page comes alone, so it's one that the
    /// program has asked for, and never goes back as one that nobody has used (`space/unused.rs`).
    pub fn brings(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
    ) -> Result<(), TouchError> {
        #[cfg(carrick_planted)]
        let _page = OnePage::<S>::begins();
        let need = match wrong!(AnEarlyPageCantDoWithout) {
            true => self.need(OnKill::End),
            false => Need::CanDoWithout,
        };
        let mut has = Supplies::none(need);
        has.is_alone = true;
        let want = PageWant {
            va,
            access,
            on_kill: OnKill::End,
        };
        let done = self.with_page_and(at, me, want, |_| {}, &mut has);
        let from = has.from.take();
        has.give_back(at);
        if let Some(from) = from {
            S::memory().wanted_soon(at, from.start())
        }
        done
    }
    /// As [`resolve`](Space::resolve), but stays in any wait on `Space::change` even if this
    /// thread is killed. Requires a [`Staying`] proof from the kernel's leaving/`Sole` helpers.
    pub fn resolve_staying<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        _staying: Staying<'_>,
        va: UserVa,
        access: Access,
    ) -> Result<(), TouchError> {
        self.with_page_on_kill(at, me, va, access, OnKill::Stay, |_| {})
    }
    /// The same, and then `f` gets the page before anything can change that. `f` only moves bytes. It sees the page
    /// through the kernel's own window, so it doesn't matter whose space this is, nor what this CPU still knows of it.
    ///
    /// Stale-TLB hits and first touches of an empty slot in an already-private, already-open block with its leaf
    /// table present complete under the shared read turn of `LayoutLock::read_or_write` (no flush is needed).
    /// Every other repair holds the list alone, from the last look at the page until its new entry is there,
    /// because a flush may come in between.
    ///
    /// No memory is taken meanwhile. If any is missing, the list is let go, and once the memory is there, it all begins
    /// again with a new look. So each round but the first comes after memory that was there.
    ///
    /// Once this has said `Ok`, the CPU does what it refused, unless somebody has changed the page again — or, on arm64,
    /// if another CPU wrote a new entry on the shared path and this CPU saw it in `Tables::look` before the writer's
    /// `dsb ishst` finished, in which case this CPU's hardware walk may miss the entry once more and fault again (callers
    /// retry). So it may have to wait for whoever has the space's `change` and isn't done, though the list is free:
    /// - [A change of rights](Space::go_over), if the page's entry only allows this because of that.
    /// - A [fork](Space::duplicate), if the page needs any change. One that has its entry can be used as before.
    /// - A [move](Space::relocate), if the page is on its way to another place.
    ///
    /// A kill ends that wait. Then it has `change` itself, so no second one comes first.
    pub(crate) fn with_page<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
        f: impl Fn(&Racy<'_>) -> R,
    ) -> Result<R, TouchError> {
        self.with_page_on_kill(at, me, va, access, OnKill::End, f)
    }
    /// What a touch here says as it stands in line for memory. A space that no program has yet is one that an `execve` still fills. That can do
    /// without: it takes the space down again, and its program hears so and goes on. Nobody ends for that.
    fn need(&self, on_kill: OnKill) -> Need {
        if self.owners.somebody_has_it() || wrong!(ANewSpaceCantDoWithout) {
            on_kill.need()
        } else {
            Need::CanDoWithout
        }
    }
    pub(crate) fn with_page_on_kill<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
        on_kill: OnKill,
        f: impl Fn(&Racy<'_>) -> R,
    ) -> Result<R, TouchError> {
        #[cfg(carrick_planted)]
        let _page = OnePage::<S>::begins();
        let mut has = Supplies::none(self.need(on_kill));
        let want = PageWant {
            va,
            access,
            on_kill,
        };
        let done = self.with_page_and(at, me, want, f, &mut has);
        has.give_back(at);
        done
    }
    /// The same. What `has` still has after that is left over.
    fn with_page_and<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        want: PageWant,
        f: impl Fn(&Racy<'_>) -> R,
        has: &mut Supplies<S>,
    ) -> Result<R, TouchError> {
        let PageWant {
            va,
            access,
            on_kill,
        } = want;
        if wrong!(AFrameJustInCase) {
            has.pages = Singles::of(S::memory().frames.take(at)?)
        }
        #[cfg(carrick_planted)]
        if wrong!(TheBytesComeTooLate) && !self.is_active() {
            return self.with_page_of_before(at, me, va, access, f);
        }
        #[cfg_attr(
            not(carrick_planted),
            expect(clippy::never_loop, reason = "only slice 9's wait comes back")
        )]
        loop {
            if let Some(done) = self.touch(at, me, va, access, has, &f)? {
                return Ok(done);
            }
            #[cfg(carrick_planted)]
            if has.waits_for_page(at, me)? {
                continue;
            }
            // It sleeps now, and somebody else may need a page.
            if !wrong!(ASleeperKeepsItsFrames) {
                has.give_back(at)
            }
            #[cfg(carrick_planted)]
            while wrong!(AWaitForAChangeIsNoTurn) {
                self.alone_on_kill(at, me, on_kill, |_, _| Ok::<_, Killed>(()))?;
                if let Some(done) = self.touch(at, me, va, access, has, &f)? {
                    return Ok(done);
                }
                if has.waits_for_page(at, me)? {
                    continue;
                }
            }
            if wrong!(AWaitForAChangeIsTwo) {
                self.alone_on_kill(at, me, on_kill, |_, _| Ok::<_, Killed>(()))?
            }
            let done = self.alone_on_kill(at, me, on_kill, |_, at| {
                self.touch(at, me, va, access, has, &f)
            })?;
            #[cfg(carrick_planted)]
            if done.is_none() && has.waits_for_page(at, me)? {
                continue;
            }
            return Ok(must(done, "nobody else changes or forks this space"));
        }
    }
    /// `None` if it has to wait for whoever has `change`.
    fn touch<H: MayAllocate, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        va: UserVa,
        access: Access,
        has: &mut Supplies<S>,
        f: &impl Fn(&Racy<'_>) -> R,
    ) -> Result<Option<R>, TouchError> {
        if ![wrong!(ATouchNeverUsesShared), wrong!(BreaksBesideAnother)].contains(&true) {
            loop {
                if wrong!(ABusyListMakesAWriter) {
                    let Some(shared) = self.layout.try_read(at, |layout, _| {
                        let frame = self.repair_shared(layout, va, access, has)?;
                        // SAFETY: as below.
                        Ok(f(&unsafe { Racy::new(S::A::window(frame), PAGE) }))
                    }) else {
                        break;
                    };
                    match shared {
                        Ok(done) => return Ok(Some(done)),
                        Err(Shared::AChangeIsOver) => return Ok(None),
                        Err(Shared::Never(why)) => return Err(why),
                        Err(Shared::Lacks { needs, exclusive }) => {
                            let took = has.take(at, needs);
                            took.inspect_err(notes_no_page::<S>)?;
                            if exclusive {
                                break;
                            }
                        }
                        Err(Shared::TakeExclusive) => break,
                    }
                } else {
                    let step = self.layout.read_or_write(
                        at,
                        me,
                        has,
                        |layout, _, has| match self.repair_shared(layout, va, access, has) {
                            Ok(frame) => {
                                // SAFETY: a page that the space keeps as long as the list is held, and all its uses are atomic, or a program's.
                                // For a write, `repair_shared` only accepts an existing writable entry or a newly claimed private zero page.
                                Ok(Ok(f(&unsafe { Racy::new(S::A::window(frame), PAGE) })))
                            }
                            Err(Shared::TakeExclusive) => Err(()),
                            Err(other) => Ok(Err(other)),
                        },
                        |layout, at, has, _how| {
                            let frame = self.repair(at, me, layout, va, access, has);
                            match frame {
                                Ok(frame) => {
                                    // SAFETY: as in the exclusive loop below.
                                    Ok(f(&unsafe { Racy::new(S::A::window(frame), PAGE) }))
                                }
                                Err(NotYet::AChangeIsOver) => Err(Shared::AChangeIsOver),
                                Err(NotYet::Never(why)) => Err(Shared::Never(why)),
                                Err(NotYet::Lacks(needs)) => Err(Shared::Lacks {
                                    needs,
                                    exclusive: true,
                                }),
                            }
                        },
                    );
                    match step {
                        Ok(done) => return Ok(Some(done)),
                        Err(Shared::AChangeIsOver) => return Ok(None),
                        Err(Shared::Never(why)) => return Err(why),
                        Err(Shared::Lacks { needs, exclusive }) => {
                            #[cfg(carrick_planted)]
                            if needs.object_page && !has.object_page {
                                has.lacks_page = true;
                                return Ok(None);
                            }
                            let took = has.take(at, needs);
                            took.inspect_err(notes_no_page::<S>)?;
                            if exclusive {
                                break;
                            }
                        }
                        Err(Shared::TakeExclusive) => break,
                    }
                }
            }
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
                has.pages = Singles::of(new)
            }
            let done = self.layout.write(at, me, |layout, at| {
                let frame = self.repair(at, me, layout, va, access, has)?;
                // SAFETY: a page that the space keeps as long as the list is held, and all its uses are atomic, or a program's.
                // Or an image's page, which is there for as long as the machine. Nobody writes to that one: for a write,
                // `repair` has put a copy there.
                Ok(f(&unsafe { Racy::new(S::A::window(frame), PAGE) }))
            });
            match done {
                Ok(done) => return Ok(Some(done)),
                Err(NotYet::AChangeIsOver) => return Ok(None),
                Err(NotYet::Never(why)) => return Err(why),
                Err(NotYet::Lacks(needs)) => {
                    #[cfg(carrick_planted)]
                    if needs.object_page && !has.object_page {
                        has.lacks_page = true;
                        return Ok(None);
                    }
                    let took = has.take(at, needs);
                    took.inspect_err(notes_no_page::<S>)?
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
        let mut has = Supplies::none(self.need(OnKill::End));
        let frame = loop {
            let found = self.layout.write(at, me, |layout, at| {
                self.repair(at, me, layout, va, access, &mut has)
            });
            match found {
                Ok(frame) => break frame,
                Err(NotYet::AChangeIsOver) => stop("nobody changes a right or forks there"),
                Err(NotYet::Never(why)) => return Err(why),
                Err(NotYet::Lacks(needs)) => {
                    has.wait_for_page(at, me, needs)?;
                    has.take(at, needs)?
                }
            }
        };
        while !S::memory().frames.is_free(frame) {
            core::hint::spin_loop()
        }
        // SAFETY: none. That's the mistake.
        Ok(f(&unsafe { Racy::new(S::A::window(frame), PAGE) }))
    }
    /// Fast path under `LayoutLock::read`: handles a stale-TLB hit or a first touch of an empty slot in an already-private,
    /// already-open block with its leaf table present and no prefetched neighbours (`new_pages == 1`).
    /// Counters and notes (`mapping.is_touched`, `block.is_open`, `block.unused`, `Tables::unpublished`) stay untouched.
    /// Everything else, including a lost CAS on the slot, falls back to `LayoutLock::write`.
    fn repair_shared(
        &self,
        layout: &Layout<S>,
        va: UserVa,
        access: Access,
        has: &mut Supplies<S>,
    ) -> Result<Frame, Shared> {
        if [
            wrong!(AnEmptyPlaceIsOnItsWay),
            wrong!(ATouchLooksOnce),
            wrong!(StaleRefusalIsAFault),
            wrong!(NobodyLooksAgain),
        ]
        .contains(&true)
        {
            return Err(Shared::TakeExclusive);
        }
        if layout.moves.as_ref().is_some_and(|moves| moves.has(va)) {
            if wrong!(ATouchMeetsAMove) {
                return Err(Shared::TakeExclusive);
            }
            return Err(Shared::AChangeIsOver);
        }
        let Some((start, mapping, rights)) = layout.allows(va, access) else {
            return Err(Shared::TakeExclusive);
        };
        let n = index((va.get() - start.get()) / PAGE as u64);
        let page = page_of(
            VaRange {
                start,
                pages: mapping.pages,
            },
            n,
        );
        let there = layout.tables.look(page);
        if let Ok(Some(now)) = there
            && may(now, access)
        {
            let waits =
                matches!(mapping.what, Mapped::Private(_)) || !wrong!(OnlyPrivateMemoryWaits);
            if layout.is_ahead && waits && !wrong!(NobodyWaitsForANewRight) {
                return Err(Shared::AChangeIsOver);
            }
            has.was_right = true;
            return Ok(layout.frame(page, &mapping.what));
        }
        if layout.is_forking {
            if wrong!(ATouchGoesOnBesideAFork) {
                return Err(Shared::TakeExclusive);
            }
            return Err(Shared::AChangeIsOver);
        }
        let nr = BlockNr::of(page);
        let missing_tables = there.err().unwrap_or(Missing(0));
        let found = layout.front.find(page);
        let can_shared = there.is_ok_and(|now| now.is_none())
            && (mapping.is_touched || wrong!(ASharedTouchSkipsFirstTouch))
            && matches!(mapping.what, Mapped::Private(None))
            && matches!(found, Found::Nothing)
            && layout.front.blocks.get(&nr).is_some_and(|b| {
                (!b.list.is_shared() || wrong!(ASharedTouchUsesASharedList))
                    && (!rights.write || b.is_open)
            });
        if !can_shared {
            let needs = Self::shared_needs_exclusive(
                layout,
                start,
                mapping,
                page,
                access,
                found,
                missing_tables,
            );
            if let Some(mut needs) = needs
                && !has.enough(&needs)
            {
                needs.pages = has.at_once(needs.pages);
                return Err(Shared::Lacks {
                    needs,
                    exclusive: true,
                });
            }
            return Err(Shared::TakeExclusive);
        }
        let block = must(layout.front.blocks.get(&nr), NO_SLOT);
        let nearby = layout.nearby(start, mapping, page);
        let new_pages = has.at_once(layout.new_pages(mapping, nearby, page));
        if new_pages != Pages(1) {
            let needs = Needs {
                pages: new_pages,
                room: false,
                list: false,
                their_block: false,
                tables: Missing(0),
                #[cfg(carrick_planted)]
                object_page: false,
            };
            if !has.enough(&needs) {
                return Err(Shared::Lacks {
                    needs,
                    exclusive: true,
                });
            }
            return Err(Shared::TakeExclusive);
        }
        self.claim_shared(layout, page, rights, block, has)
    }
    /// Claims an empty slot under `LayoutLock::read` and writes + publishes its page-table entry.
    fn claim_shared(
        &self,
        layout: &Layout<S>,
        page: UserVa,
        rights: Rights,
        block: &Block<S>,
        has: &mut Supplies<S>,
    ) -> Result<Frame, Shared> {
        let slot = must(block.list.slots().get(place(page)), NO_SLOT);
        let Some(new) = has.pages.next() else {
            return Err(Shared::Lacks {
                needs: Needs::one_page(),
                exclusive: false,
            });
        };
        if rights.execute
            && ![
                wrong!(ANewPageRunsOldCode),
                wrong!(ZerosNotPublished),
                wrong!(ASharedCodePageRunsOldCode),
            ]
            .contains(&true)
        {
            S::A::publish_code(new.frame());
        }
        if wrong!(ASharedTouchClaimsAfterEntry) {
            let frame = new.frame();
            layout.tables.fill_one_shared(page, frame, rights);
            self.layout.counts.has_one_beside(S::A::cpu().id);
            S::between_claim_and_entry();
            return match slot.claim(new) {
                Ok(frame) => Ok(frame),
                Err(unused) => {
                    has.pages = Singles::of(unused);
                    Err(Shared::TakeExclusive)
                }
            };
        }
        S::before_claim();
        if !block.is_open {
            block.names.forgets()
        }
        match slot.claim(new) {
            Ok(frame) => {
                S::between_claim_and_entry();
                layout.tables.fill_one_shared(page, frame, rights);
                self.layout.counts.has_one_beside(S::A::cpu().id);
                Ok(frame)
            }
            Err(unused) => {
                if wrong!(ALostClaimKeepsItsPage) {
                    let _ = unused.into_frame();
                } else {
                    has.pages = Singles::of(unused);
                }
                Err(Shared::TakeExclusive)
            }
        }
    }
    /// Computes what an exclusive repair will need while still holding `LayoutLock::read`, so we don't
    /// take an extra `LayoutLock::write` hold just to discover what to allocate.
    fn shared_needs_exclusive(
        layout: &Layout<S>,
        start: UserVa,
        mapping: &Mapping<S>,
        page: UserVa,
        access: Access,
        found: Found,
        missing_tables: Missing,
    ) -> Option<Needs> {
        if [
            wrong!(BreakTakesOutFirst),
            wrong!(OnlyAPageOfItsOwnChangesTheList),
        ]
        .contains(&true)
        {
            return None;
        }
        let nr = BlockNr::of(page);
        let is_new = matches!(found, Found::NoBlock);
        let writes = matches!(access, Access::Write);
        match found {
            Found::Shared(_) if writes => Some(Needs {
                pages: Pages(1),
                room: false,
                list: layout.front.is_shared(nr),
                their_block: false,
                tables: missing_tables,
                #[cfg(carrick_planted)]
                object_page: false,
            }),
            Found::Own | Found::Shared(_) => (missing_tables.0 > 0).then_some(Needs {
                pages: Pages(0),
                room: false,
                list: false,
                their_block: false,
                tables: missing_tables,
                #[cfg(carrick_planted)]
                object_page: false,
            }),
            Found::NoBlock | Found::Nothing if matches!(mapping.what, Mapped::Private(None)) => {
                let nearby = layout.nearby(start, mapping, page);
                Some(Needs {
                    pages: layout.new_pages(mapping, nearby, page),
                    room: is_new,
                    list: is_new || layout.front.is_shared(nr),
                    their_block: false,
                    tables: missing_tables,
                    #[cfg(carrick_planted)]
                    object_page: false,
                })
            }
            Found::NoBlock | Found::Nothing if matches!(mapping.what, Mapped::Private(Some(_))) => {
                let before = Pages(index((page.get() - start.get()) / PAGE as u64));
                let pages = match mapping.what.below(before) {
                    Below::Image(_) if !writes => Pages(0),
                    Below::Image(_) | Below::Damaged(_) | Below::Zeros => Pages(1),
                    Below::Nothing | Below::Everybodys(_) | Below::Files(..) => return None,
                };
                Some(Needs {
                    pages,
                    room: is_new,
                    list: is_new || layout.front.is_shared(nr),
                    their_block: false,
                    tables: missing_tables,
                    #[cfg(carrick_planted)]
                    object_page: !wrong!(AnObjectPageNeverWaits),
                })
            }
            Found::NoBlock | Found::Nothing => None,
        }
    }
    /// Which frame it is. If it fails, nothing has changed.
    fn repair(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &mut Layout<S>,
        va: UserVa,
        access: Access,
        has: &mut Supplies<S>,
    ) -> Result<Frame, NotYet> {
        S::exclusive_touch();
        if layout.moves.as_ref().is_some_and(|moves| moves.has(va)) && !wrong!(ATouchMeetsAMove) {
            return Err(NotYet::AChangeIsOver);
        }
        let Some((start, mapping, rights)) = layout.allows(va, access) else {
            return Err(layout.refuses(va, access));
        };
        let n = index((va.get() - start.get()) / PAGE as u64);
        let page = page_of(
            VaRange {
                start,
                pages: mapping.pages,
            },
            n,
        );
        let there = layout.tables.look(page);
        let trusts = wrong!(ATouchLooksOnce) && has.pages.left().0 > 0;
        if !trusts && there.is_ok_and(|now| now.is_some_and(|now| may(now, access))) {
            // Somebody else has repaired it, or this CPU refused by what it still knew. It looks again if the program comes back
            // to it: every CPU has flushed since, or the refusal alone does it (`Arch::may_write_now`, DESIGN.md D7).
            return layout.was_right((va, access), page, &mapping.what, has);
        }
        if layout.is_forking && !wrong!(ATouchGoesOnBesideAFork) {
            return Err(NotYet::AChangeIsOver);
        }
        let nearby = layout.nearby(start, mapping, page);
        let mut found = layout.front.find(page);
        if trusts && !matches!(found, Found::NoBlock) {
            found = Found::Nothing
        }
        let writes = matches!(access, Access::Write);
        let tables = there.err().unwrap_or(Missing(0));
        let mut needs = layout.needs(page, &mapping.what, &found, access, tables);
        let does = match &found {
            Found::Own => Does::Keep,
            Found::Shared(old) if writes => Does::Fill(Some(Copied::all_of(*old))),
            Found::Shared(_) => Does::Keep,
            Found::NoBlock | Found::Nothing => {
                mapping.begins_with(at, Pages(n), access, &needs, has)?
            }
        };
        needs.pages = match does {
            Does::Fill(None) => has.at_once(layout.new_pages(mapping, nearby, page)),
            Does::Fill(Some(_)) => Pages(1),
            Does::Keep | Does::Show(_) | Does::Enter(..) => Pages(0),
        };
        if wrong!(OnlyAPageOfItsOwnChangesTheList) && matches!(does, Does::Show(_)) {
            needs.list = needs.room
        }
        if !has.enough(&needs) {
            if wrong!(BreakTakesOutFirst) && !needs.room {
                self.replace(at, layout, page, None, None, has)
            }
            return Err(NotYet::Lacks(needs));
        }
        let is_first = !mapping.is_touched;
        let may_be = mapping.what.of_the_files(rights);
        self.put_list(layout, page, &needs, has)
            .map_err(NotYet::has_enough_owners::<S>)?;
        // Nothing can fail from here on.
        if is_first {
            layout.first_touch(start, access)
        }
        if let Does::Enter(frame, came) = does {
            let rights = may_be;
            Self::enters(at, me, layout, (page, nearby, rights), (frame, came), has);
            return Ok(frame);
        }
        let plan = Plan {
            page,
            rights,
            access,
            nearby,
            needs,
            does,
        };
        self.install_page(at, me, layout, plan, has);
        Ok(layout.front.frame(page))
    }
    /// A page of a file gets its entry. If it was there before the touch, others `nearby` may be too.
    #[inline(never)]
    fn enters(
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &mut Layout<S>,
        (page, nearby, rights): (UserVa, Nearby, Rights),
        (frame, came): (Frame, Came),
        has: &mut Supplies<S>,
    ) {
        layout.enters_a_files(page, frame, rights, has);
        if came == Came::Before {
            Self::brings_a_files(at, me, layout, page, nearby, rights)
        }
    }
    /// The pages of a file that are there and `nearby` get an entry too, if they have none. It takes no memory.
    #[inline(never)]
    fn brings_a_files(
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &mut Layout<S>,
        page: UserVa,
        nearby: Nearby,
        rights: Rights,
    ) {
        let mut turns = Turns(Some(nearby.range()), AT_ONCE);
        while let Some(turn) = turns.next(&layout.front) {
            if me.word().alive().is_err() {
                return;
            }
            let Some((start, mapping)) = layout.at(page) else {
                return;
            };
            let Some((file, first)) = mapping.what.file() else {
                return;
            };
            let mut frames = [None; AT_ONCE];
            let frames = must(frames.get_mut(..turn.pages.0), NO_SLOT);
            let before = Pages(index((turn.start.get() - start.get()) / PAGE as u64));
            file.those_there(at, first.behind(before), frames);
            let Layout { front, tables, .. } = layout;
            front.covers(turn, frames);
            let block = must(front.blocks.get_mut(&BlockNr::of(turn.start)), NO_SLOT);
            tables.fill_files(turn, frames, rights, &mut block.names);
            tables.publish()
        }
    }
    /// A cut: all entries go that name a page of `file` from `first` on. Nobody finds such a page any more, so none comes back. It goes to its
    /// end, also after a kill.
    ///
    /// Whoever moves a mapping has the `change`, so none gets past this. A touch may bring other pages in between.
    pub(crate) fn loses(
        &self,
        at: &mut At<'_, SizeL>,
        me: &Current<'_, S>,
        file: &Data<S>,
        first: PageNr,
    ) {
        let done = self.alone_on_kill(at, me, OnKill::Stay, |_, at| {
            let mut next = UserVa::new(0);
            while let Some(from) = next {
                next = self.layout.write(at, me, |layout, at| {
                    self.loses_some(at, layout, from, |_, _, its| {
                        ptr::eq(its, file).then_some(first)
                    })
                });
                if next.is_some() {
                    S::pauses(at)
                }
            }
            Ok::<_, Killed>(())
        });
        must(done.ok(), "no kill ends this")
    }
    /// This is a new child, which nobody else has yet. It may have got copies from its parent after a cut of their file had been here. So it asks
    /// each such file how long it is, before the parent's `change` is free.
    ///
    /// A cut sets the length before it looks for memories, and this one is among them already. So either the cut finds the copies, or this does.
    fn asks_its_files(&self, at: &mut At<'_, ChangeL>, me: &Current<'_, S>) {
        let mut next = UserVa::new(0);
        while let Some(from) = next {
            next = self.layout.write(at, me, |layout, at| {
                self.loses_some(at, layout, from, |at, what, its| {
                    what.has_copies().then(|| its.end(at))
                })
            });
            if wrong!(AChildAsksOnce) {
                break;
            }
            if next.is_some() {
                S::pauses(at)
            }
        }
    }
    /// The same for what lies in one block, or for so many mappings of other things. Where a program has copies it's only so many pages, because
    /// those go too, and wait for the flush. Says where it goes on.
    fn loses_some(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        from: UserVa,
        mut loses: impl FnMut(&mut At<'_, LayoutL>, &Mapped<S>, &Data<S>) -> Option<PageNr>,
    ) -> Option<UserVa> {
        let (shown, next) = layout.shows_lost(from, |what, file| loses(at, what, file));
        let Some(shown) = shown else { return next };
        let has_copies = (layout.at(shown.start)).is_some_and(|(_, its)| its.what.has_copies());
        let mut turns = Turns(Some(shown), AT_ONCE);
        let Some(turn) = turns.next(&layout.front) else {
            return UserVa::new(shown.end());
        };
        let block = BlockNr::of(turn.start);
        let mut old = Shootdown::new(self);
        let mut next = Some(turn);
        // Another mapping may begin in the same block, behind this one.
        let mut ends = if wrong!(ACutSeesOneMappingInABlock) {
            block.range().end()
        } else {
            shown.end().min(block.range().end())
        };
        while let Some(turn) = next {
            layout.change_turn(turn, To::Gone, &mut old);
            if has_copies {
                let took = layout.front.take_out(turn, &mut old);
                let has_all = matches!(took, Taken::Took | Taken::Nothing);
                check(
                    has_all,
                    "PAGE: two programs have one list with copies of a file",
                );
                next = None;
                ends = end_of(turn.start, turn.pages);
                continue;
            }
            next = turns
                .next(&layout.front)
                .filter(|next| BlockNr::of(next.start) == block)
        }
        let _ = self.give_back_if_empty(at, layout, block, &mut old);
        if wrong!(ACutDoesntFlush) {
            old.pretend()
        }
        old.release(at);
        UserVa::new(ends)
    }
    /// Commits a prepared repair once `has` holds everything in `plan.needs`, and the page has a list of the space's own if it needs one.
    fn install_page(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &mut Layout<S>,
        plan: Plan<S>,
        has: &mut Supplies<S>,
    ) {
        let Plan {
            page,
            rights,
            access,
            nearby,
            needs,
            does,
        } = plan;
        let was_there = matches!(does, Does::Keep);
        let is_an_images = matches!(does, Does::Show(PageRef::Image(_)));
        self.put_page(at, layout, page, rights, does, has);
        if is_an_images {
            self.show_neighbours(me, layout, page, nearby, rights)
        }
        let many = if wrong!(NobodyLooksAgain) {
            Pages(1 + has.pages.left().0)
        } else {
            needs.pages
        };
        let new = nearby.from(page, many);
        self.show_new(at, me, layout, new, rights, has);
        // The page was there, and only its entry wasn't. So it is with the others, if this is a new child.
        if was_there && (!matches!(access, Access::Write) || wrong!(AWriteBringsToo)) {
            layout.bring_neighbours(me, nearby, rights)
        }
    }
    /// The page is there after this, and has an entry with these rights.
    fn put_page(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        page: UserVa,
        rights: Rights,
        does: Does<S>,
        has: &mut Supplies<S>,
    ) {
        // Before any entry says that it may run.
        let forgets = match &does {
            Does::Keep | Does::Enter(..) => false,
            Does::Show(_) => wrong!(ImageCodeNotPublished),
            Does::Fill(Some(_)) => wrong!(CopiedCodeNotPublished),
            Does::Fill(None) if wrong!(ANewPageRunsOldCode) => true,
            Does::Fill(None) => wrong!(ZerosNotPublished),
        };
        if matches!(does, Does::Fill(Some(_)))
            && wrong!(ACopyKeepsTheOldPage)
            && let Some(old) = layout.front.slot_mut(page).counted()
        {
            must(
                S::memory().frames.share(old).ok(),
                "there is room for one more",
            );
        }
        let new = does.page(&mut has.pages);
        if let Some(new) = &new
            && rights.execute
            && !forgets
        {
            S::A::publish_code(new.frame())
        }
        self.replace(at, layout, page, new, Some(rights), has);
    }
    /// The page's block is there after this, and its list is the space's own, if the touch needs that. If a page of the old list has as
    /// many owners as it may, nothing has changed.
    fn put_list(
        &self,
        layout: &mut Layout<S>,
        page: UserVa,
        needs: &Needs,
        has: &mut Supplies<S>,
    ) -> Result<(), NoMemory> {
        let takes = needs.room || (needs.list && !wrong!(ASharedListIsChanged));
        let Some(list) = has.list.take_if(|_| takes) else {
            return Ok(());
        };
        let nr = BlockNr::of(page);
        if let Some(room) = has.room.take_if(|_| needs.room) {
            layout.front.add(nr, room, Block::new(list));
            return Ok(());
        }
        let leaves_out =
            wrong!(TheNewListLeavesOneOut) && matches!(layout.front.find(page), Found::Shared(_));
        self.own_list(layout, nr, list)?;
        if leaves_out {
            drop(layout.front.puts(page, PageSlot::empty()))
        }
        Ok(())
    }
    /// Somebody reads a page of an image for the first time. The pages around it come too, as far as they are `nearby` and the
    /// file's, and their places are empty.
    ///
    /// It takes no memory: they have their block together with that page. Whoever writes brings only that one page: the first write
    /// to a page that is there already is a flush.
    fn show_neighbours(
        &self,
        me: &Current<'_, S>,
        layout: &mut Layout<S>,
        page: UserVa,
        nearby: Nearby,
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
        let around = nearby.in_row(page, many);
        for va in each_page(around.range()) {
            let is_free = matches!(layout.front.find(va), Found::Nothing);
            if va == page || !is_free && !wrong!(NeighboursCoverAnOwnPage) {
                continue;
            }
            let before = Pages(index((va.get() - start.get()) / PAGE as u64));
            let its = match mapping.what.below(before) {
                Below::Image(its) => its,
                Below::Damaged(its) if wrong!(ANeighbourIsShownWhole) => its.from,
                Below::Damaged(_)
                | Below::Nothing
                | Below::Zeros
                | Below::Everybodys(_)
                | Below::Files(..) => continue,
            };
            if rights.execute && !wrong!(ANeighboursCodeNotPublished) {
                S::A::publish_code(its)
            }
            drop(layout.front.puts(va, PageSlot::new(PageRef::Image(its))))
        }
        layout.enter(me, around, rights)
    }
    /// The first of these pages has come just now, and the others come with it, as far as `has` brings them. Nobody has touched them,
    /// and they are zeros. If more came than have a place here, the rest goes back with `has`.
    fn show_new(
        &self,
        at: &mut At<'_, LayoutL>,
        me: &Current<'_, S>,
        layout: &mut Layout<S>,
        new: Nearby,
        rights: Rights,
        has: &mut Supplies<S>,
    ) {
        let Some(others) = behind(new.range(), Pages(1)) else {
            return;
        };
        let mut came = Pages(0);
        for (va, new) in each_page(others).zip(&mut has.pages) {
            drop(layout.front.puts(va, PageSlot::unused(new)));
            if let Some(block) = layout.front.blocks.get_mut(&BlockNr::of(va))
                && !wrong!(ABlockForgetsWhatCameAlong)
            {
                block.has_unused(place(va) / AT_ONCE)
            }
            came.0 += 1
        }
        if came.0 > 0 {
            if !wrong!(PagesCountBeforeTheyAreThere) {
                S::memory().frames.more_unused(at)
            }
            layout.enter(me, new.from(others.start, came), rights)
        }
    }
    /// Gives the page a new entry with these rights. If there is a `new` one, that takes its place.
    ///
    /// The old entry out, a flush, and only then the new one: no two CPUs may have different pages here (Arm DDI
    /// 0487N.a, D8.17.2, R_WHZWS). A page that nobody has touched has no old entry, and then nobody flushes. If it's the same page
    /// and one may only write there now, that is no other page to anybody, and [`Tables::adds_write`] does it.
    fn replace(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        va: UserVa,
        new: Option<PageRef<S>>,
        to: Option<Rights>,
        has: &mut Supplies<S>,
    ) {
        if new.is_none()
            && let Some(rights) = to
            && !wrong!(ANewRightFlushes)
        {
            #[cfg(carrick_planted)]
            if wrong!(ANewRightTakesTwoFaults)
                && EVERY_OTHER_TIME.fetch_not(atomic::Ordering::Relaxed)
            {
                return;
            }
            let turn = layout.front.turn(one_page(va));
            if layout.tables.adds_write(self.root(), turn, rights).is_ok() {
                return;
            }
        }
        let mut old = Shootdown::new(self);
        let forgets = match new {
            Some(_) if wrong!(AnImagesPageIsRemembered) => {
                layout.front.slot(va).counted().is_none()
            }
            Some(_) => wrong!(BreakDoesntFlush),
            None => false,
        };
        let page = one_page(va);
        layout
            .tables
            .change(layout.front.turn(page), To::Gone, &mut old);
        if let Some(new) = new {
            Front::<S>::goes_out(layout.front.puts(va, PageSlot::new(new)), &mut old)
        }
        if forgets {
            old.pretend()
        } else {
            old.release(at)
        }
        let Some(rights) = to else { return };
        let (turn, spare) = (layout.front.turn(page), &mut has.tables);
        layout.tables.fill(turn, rights, Old::Gone, Some(spare));
        layout.tables.publish()
    }
}

/// For `ANewRightTakesTwoFaults`.
#[cfg(carrick_planted)]
#[expect(
    clippy::disallowed_types,
    reason = "nobody waits for it, and it guards nothing"
)]
static EVERY_OTHER_TIME: atomic::AtomicBool = atomic::AtomicBool::new(true);

/// Why a step of a move can't be made ready.
enum NotReady {
    /// It needs a list, for a block that isn't there yet or that another space has too.
    Lacks {
        /// It isn't there, so it needs a place too.
        room: bool,
    },
    /// A page has as many owners as it may, so there is no list of the space's own.
    NoMemory,
}
impl From<NoMemory> for NotReady {
    fn from(_: NoMemory) -> Self {
        NotReady::NoMemory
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
    /// A file's page gets an entry, and no place in the set.
    Enter(Frame, Came),
}
impl<S: Sys> Does<S> {
    /// The page that goes there, with its bytes. If it's one of the space's own, that is the next one of `own`.
    fn page(self, own: &mut Singles<S>) -> Option<PageRef<S>> {
        match self {
            Does::Keep | Does::Enter(..) => None,
            Does::Show(its) => Some(its),
            Does::Fill(old) => {
                let new = must(own.next(), "it has all that it needs");
                if let Some(old) = old
                    && !wrong!(BreaksBesideAnother)
                {
                    copy_page(old, &new)
                }
                Some(PageRef::Ram(new))
            }
        }
    }
}
/// What [`Space::repair`] commits once [`Supplies`] holds everything in `needs`.
struct Plan<S: Sys> {
    page: UserVa,
    rights: Rights,
    access: Access,
    nearby: Nearby,
    needs: Needs,
    does: Does<S>,
}
/// What it takes to make a page usable, besides what is there.
#[derive(Clone, Copy)]
struct Needs {
    /// The page itself, or a copy of it. If it's more than one, the others are those behind it, and nobody needs them: whoever finds
    /// fewer goes on with what there is.
    pages: Pages,
    /// A place for the block. Nobody has touched any page of it.
    room: bool,
    /// The block's list, or one of its own, because another space has that one too.
    list: bool,
    /// One of the object's.
    their_block: bool,
    tables: Missing,
    /// Slice 9's wait for a page of an object (3.12).
    #[cfg(carrick_planted)]
    object_page: bool,
}
/// Why [`Space::repair_shared`] couldn't finish under `LayoutLock::read`.
enum Shared {
    /// Needs memory before trying again; if `exclusive` is true, retry under `LayoutLock::write`.
    Lacks { needs: Needs, exclusive: bool },
    /// A change, move, or fork is in flight; caller must wait on `Space::change`.
    AChangeIsOver,
    /// Fault or unrecoverable error from an upgraded exclusive repair.
    Never(TouchError),
    /// Needs `LayoutLock::write` (missing block/table, shared list, COW, not open, or lost CAS).
    TakeExclusive,
}
impl Needs {
    const fn one_page() -> Needs {
        Needs {
            pages: Pages(1),
            room: false,
            list: false,
            their_block: false,
            tables: Missing(0),
            #[cfg(carrick_planted)]
            object_page: false,
        }
    }
}
#[cfg(carrick_planted)]
impl Needs {
    const fn only_object_page() -> Needs {
        Needs {
            pages: Pages(0),
            room: false,
            list: false,
            their_block: false,
            tables: Missing(0),
            object_page: true,
        }
    }
}
/// Memory for a repair, taken while nothing is held. What is left over goes back, and is counted.
///
/// Something is left over if somebody else was faster: a thread of the same program has repaired the page, or the only
/// other one who had it has made a copy and let go. Nobody can know that before, because each space has a lock of its own.
struct Supplies<S: Sys> {
    pages: Singles<S>,
    room: Option<BlockRoom<S>>,
    list: Option<List<S>>,
    their_block: Option<NewBlock<S>>,
    tables: Spare<S>,
    /// The page of an image, or of the kernel, that the touch has found below the space's own.
    from: Option<Frame>,
    /// How badly the touch needs what it still lacks, and which kill ends its wait for that.
    need: Need,
    /// The entry allowed the access already, so there was nothing to repair.
    was_right: bool,
    /// The touch is for each page by itself, so none [comes with it](Layout::new_pages).
    is_alone: bool,
    /// Whether this touch has already waited for its object's page (3.12).
    #[cfg(carrick_planted)]
    object_page: bool,
    /// `touch` hit a missing object page and returned so `with_page_and` can release `Space::change`
    /// before waiting for the page (3.12).
    #[cfg(carrick_planted)]
    lacks_page: bool,
}
/// The running thread is about one page for as long as it has this. Whoever takes [`Supplies`] has it before them, and so for longer.
#[cfg(carrick_planted)]
struct OnePage<S: Sys>(core::marker::PhantomData<S>);
#[cfg(carrick_planted)]
impl<S: Sys> OnePage<S> {
    fn begins() -> OnePage<S> {
        S::for_a_page(ForAPage::Begins);
        OnePage(core::marker::PhantomData)
    }
}
#[cfg(carrick_planted)]
impl<S: Sys> Drop for OnePage<S> {
    fn drop(&mut self) {
        S::for_a_page(ForAPage::Ends)
    }
}
impl<S: Sys> Drop for Supplies<S> {
    fn drop(&mut self) {
        let lists = self.list.iter().count() + self.their_block.iter().count();
        Self::are_unused(self.pages.left().0 + lists + self.tables.left())
    }
}
impl<S: Sys> Supplies<S> {
    const fn none(need: Need) -> Supplies<S> {
        Supplies {
            pages: Singles::none(),
            room: None,
            list: None,
            their_block: None,
            tables: Spare::none(),
            from: None,
            need,
            was_right: false,
            is_alone: false,
            #[cfg(carrick_planted)]
            object_page: false,
            #[cfg(carrick_planted)]
            lacks_page: false,
        }
    }
    /// Bare: a count of frames.
    fn are_unused(frames: usize) {
        for _ in 0..frames {
            if !wrong!(UnusedIsntCounted) {
                S::count(Count::FrameUnused);
                #[cfg(carrick_planted)]
                S::for_a_page(ForAPage::AFrameIsUnused)
            }
        }
    }
    /// Nobody needs what is left. Pages are free again when this returns, because there may be up to 64 of them that nobody has asked
    /// for, and somebody else may need one just now. The rest goes back at the next drain point.
    fn give_back<H: MaySleep>(&mut self, at: &mut At<'_, H>) {
        self.keep(at, Pages(0))
    }
    /// The same, but it needs so many of them itself.
    fn keep<H: MaySleep>(&mut self, at: &mut At<'_, H>, needs: Pages) {
        if wrong!(UnusedPagesTakeTheirTime) {
            return;
        }
        let pages = self.pages.all_but(needs);
        Self::are_unused(pages.left().0);
        S::memory().frames.give_back(at, pages)
    }
    /// So many of these pages come with one touch.
    fn at_once(&self, pages: Pages) -> Pages {
        let is_alone = self.is_alone && !wrong!(APopulatedPageMayGoBack);
        if is_alone { pages.min(Pages(1)) } else { pages }
    }
    fn for_everybody(&mut self) -> Brings<'_, S> {
        Brings {
            pages: &mut self.pages,
            block: &mut self.their_block,
        }
    }
    fn enough(&self, needs: &Needs) -> bool {
        let enough = (self.pages.left().0 > 0 || needs.pages.0 == 0)
            && (self.room.is_some() || !needs.room)
            && (self.list.is_some() || !needs.list)
            && (self.their_block.is_some() || !needs.their_block)
            && self.tables.covers(needs.tables);
        #[cfg(carrick_planted)]
        let enough = enough && (self.object_page || !needs.object_page);
        enough
    }
    fn take<H: MayAllocate>(&mut self, at: &mut At<'_, H>, needs: Needs) -> Result<(), TakeError> {
        let need = self.need;
        let more = [
            needs.room && self.room.is_none(),
            needs.list && self.list.is_none(),
            needs.their_block && self.their_block.is_none(),
            !self.tables.covers(needs.tables),
        ];
        let own = Pages(needs.pages.0.min(1));
        if more.contains(&true) && self.pages.left() > own && !wrong!(ATouchKeepsWhatItMayNotNeed) {
            // Somebody has changed something since the last look, so it needs more than a page now. It would only like all but one of
            // these, and there may be no other memory.
            self.keep(at, own)
        }
        if needs.room && self.room.is_none() {
            let room = Vacant::new_as(at, need);
            #[cfg(carrick_planted)]
            self.may_lose_its_frame(&room);
            self.room = Some(room?)
        }
        if needs.list && self.list.is_none() {
            let list = S::memory().frames.take_as(at, need);
            #[cfg(carrick_planted)]
            self.may_lose_its_frame(&list);
            self.list = Some(List::new(list?))
        }
        if needs.their_block && self.their_block.is_none() {
            self.their_block = Some(NewBlock::take(at, need)?)
        }
        if !self.tables.covers(needs.tables) {
            let tables = self.tables.fill(at, needs.tables, need);
            #[cfg(carrick_planted)]
            if tables.is_err() && wrong!(AMissingTableLosesTheList) {
                #[expect(clippy::mem_forget, reason = "that's the mistake")]
                mem::forget(self.list.take())
            }
            tables?
        }
        // The last, because all others are needed, and of these only one is.
        if needs.pages.0 > 0 && self.pages.left().0 == 0 {
            if wrong!(TouchTakesTwoFrames) {
                drop(S::memory().frames.take(at)?)
            }
            self.pages = S::memory().frames.take_singles(at, needs.pages, need)?
        }
        Ok(())
    }
}
#[cfg(carrick_planted)]
impl<S: Sys> Supplies<S> {
    fn waits_for_page<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
    ) -> Result<bool, TouchError> {
        let lacks = mem::take(&mut self.lacks_page);
        if lacks {
            self.wait_for_page(at, me, Needs::only_object_page())?;
        }
        Ok(lacks)
    }
    /// Waits for a page of an object with `Space::change`, `LayoutL`, and all cached supplies
    /// released, modeling slice 9's host wait (3.12).
    fn wait_for_page<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        needs: Needs,
    ) -> Result<(), TouchError> {
        if needs.object_page && !self.object_page {
            self.give_back(at);
            if !wrong!(APageWaitKeepsSupplies) {
                let is_alone = self.is_alone;
                *self = Supplies::none(self.need);
                self.is_alone = is_alone
            }
            S::wait_until_fatal(at, me, |at, me, until| {
                let until = if wrong!(APageWaitIsDeafToSignals) {
                    Until::default()
                } else {
                    until
                };
                S::memory().later.wait(at, me, crate::later::PAGE, until)
            })?;
            self.object_page = true;
        }
        Ok(())
    }
    /// If there was no memory for what else it needs.
    fn may_lose_its_frame<T, E>(&mut self, got: &Result<T, E>) {
        if got.is_err() && wrong!(ATouchLosesItsFrame) {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            mem::forget(mem::replace(&mut self.pages, Singles::none()))
        }
    }
}
/// Why a page can't be used at this moment.
enum NotYet {
    /// It can, once this is there.
    Lacks(Needs),
    /// It can, once that is so. Whoever changes a right, or moves the page to another place, has `change` until then.
    AChangeIsOver,
    Never(TouchError),
}
impl NotYet {
    /// A page that it needs has as many owners as it may. The program lacks a page, as if there were no memory for it.
    fn has_enough_owners<S: Sys>(_: NoMemory) -> NotYet {
        S::notes(Noted::NoPage);
        NotYet::Never(TouchError::NoMemory)
    }
}

/// Why a CPU has refused an access that is possible now: [`Space::resolve`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The page's entry didn't allow it, and now it does.
    Repaired,
    /// The entry allowed it already. The CPU went by an old one, or another CPU has repaired the page meanwhile:
    /// [`Count::StaleRefusal`].
    OldEntry,
}
/// Why a page can't be used at all.
#[derive(Debug)]
pub enum TouchError {
    Killed(Killed),
    /// As in [`AccessError`].
    NoMemory,
    /// That's the program's own mistake.
    Fault(NoAccess),
    /// The mapping allows it, and what is mapped there has no such page: a file ends before it.
    PastTheEnd,
    /// The same, but the file is so long. It has no page there yet, and there is no room for one: its tree is full, or the files have all of the
    /// machine's memory that they may have.
    NoRoom,
}
/// Why a program may not do that there. The list of mappings says it, and never what a CPU still remembers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAccess {
    /// Nothing is mapped there.
    NothingThere,
    /// Something is, and it doesn't allow that. Nobody has touched it, or nobody may use it at all.
    NotAllowed,
    /// It may be read, and somebody has touched it. Whether this space's tables have the page already says nothing: a child gets its
    /// entries when it touches them.
    PageNotAllowed,
    /// The program wants to run what it may read. Nobody has touched it.
    OnlyData,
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
    /// Not for the list of mappings, nor for a list of the space's own pages. For the pages themselves nobody takes any here.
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
impl From<Killed> for TouchError {
    fn from(why: Killed) -> Self {
        TouchError::Killed(why)
    }
}
/// A program lacks a page. If its thread was killed, nobody knows that, and it isn't noted.
fn notes_no_page<S: Sys>(why: &TakeError) {
    match why {
        TakeError::NoMemory => S::notes(Noted::NoPage),
        TakeError::Killed(_) => {}
    }
}
impl From<TakeError> for TouchError {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => TouchError::NoMemory,
            TakeError::Killed(why) => TouchError::Killed(why),
        }
    }
}
impl From<NoMemory> for TouchError {
    fn from(_: NoMemory) -> Self {
        TouchError::NoMemory
    }
}
impl From<TakeError> for NoFork {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoFork::NoMemory,
            TakeError::Killed(why) => NoFork::Killed(why),
        }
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
impl From<TakeError> for MapError {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => MapError::NoMemory,
            TakeError::Killed(why) => MapError::Killed(why),
        }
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
    /// The container has [as many](crate::MostThreads) threads and processes as it may.
    TooMany,
    Killed(Killed),
}

pub struct NewMapping<S: Sys> {
    /// `None` if nothing may be done there, until somebody changes that.
    pub rights: Option<Rights>,
    pub mark: Mark,
    pub what: Mapped<S>,
}
/// What is in the pages of a mapping that nobody has touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shows {
    /// There are no pages, only addresses.
    Nothing,
    Zeros,
    /// What an object has. Whoever writes gets a copy.
    Copies,
    /// The object's own pages.
    Shared,
}
/// A mapping, or as much of it as lies in the range that somebody has asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub range: VaRange,
    pub rights: Option<Rights>,
    /// It can't have more than these. `None` if it has only addresses.
    pub most: Option<Rights>,
    pub shows: Shows,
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
/// Whether a [copy of a space](Space::duplicate) has this mapping too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goes {
    Too,
    /// Nothing is there in the copy.
    StaysHere,
    /// Yes, but with this mark, and with its pages or without.
    As(Mark, ItsPages),
    /// It should, but there may not be memory for all of it once more. So there is no copy.
    NoMemory,
}
/// Whether a copy of a mapping has its pages too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItsPages {
    Go,
    /// Each page of the copy is what the mapping begins with.
    StayHere,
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
    /// The same, for pages that are about to come from elsewhere. So no other stays behind there, and without memory for
    /// that nothing has changed ([`Rooms::lists`]).
    Empty,
    /// All that is mapped there stays, and its pages go. Without memory nothing has changed here either, because the mappings
    /// still reach the pages.
    Forgotten,
    /// This one, or what is left of it.
    New(Mapping<S>),
    /// It keeps its pages.
    Other(Asked<'f>),
}
impl<S: Sys> Becomes<'_, S> {
    /// Without memory for a list of its own it goes on all the same ([`Rooms::lists`]).
    fn does_without_lists(&self) -> bool {
        match self {
            Becomes::Free => !wrong!(AShrinkNeedsMemory),
            Becomes::Forgotten => wrong!(WhatIsForgottenMayStay),
            Becomes::Empty | Becomes::New(_) | Becomes::Other(_) => false,
        }
    }
}
/// What is mapped in a space, while nobody else changes that. [`Space::change`] lends it.
pub struct Mappings<'a, S: Sys> {
    space: &'a Space<S>,
    pub notes: &'a mut Notes,
}
impl<S: Sys> Mappings<'_, S> {
    /// New [shared memory](MemObject::zeros). It counts for this space's container.
    pub fn zeros<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        len: Pages,
    ) -> Result<Ref<MemObject<S>>, TakeError> {
        MemObject::zeros(at, len, self.space.is_for())
    }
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
    /// Goes from mapping to mapping, as far as each lies in `range`, until `does` says that it's enough. It may change the one that it
    /// hears of. There may be very many, so the others have a turn in between, and a kill ends it.
    pub fn each_in(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
        mut does: impl FnMut(
            &mut Self,
            &mut At<'_, ChangeL>,
            &Part,
        ) -> Result<ControlFlow<()>, MapError>,
    ) -> Result<(), MapError> {
        let (mut left, mut since) = (range, 0);
        loop {
            if !wrong!(AWalkIsDeaf) {
                me.word().alive()?
            }
            let Some(part) = self.first_in(at, me, left) else {
                return Ok(());
            };
            if does(self, at, &part)?.is_break() {
                return Ok(());
            }
            let done = (part.range.end() - left.start.get()) / PAGE as u64;
            let Some(behind) = behind(left, Pages(index(done))) else {
                return Ok(());
            };
            (left, since) = (behind, since + 1);
            if since == IN_ONE_PIECE && !wrong!(AWalkKeepsItsCpu) {
                since = 0;
                gives_way(at, me)
            }
        }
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
    /// The lowest mapping that is like that, and all of it. There may be very many, so it goes in pieces as a change does, and
    /// hears a kill in between. Nobody else changes any meanwhile.
    pub fn find(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        mut like: impl FnMut(&Part) -> bool,
    ) -> Result<Option<Part>, Killed> {
        let mut next = UserVa::new(0);
        while let Some(from) = next {
            if !wrong!(ASearchIsDeaf) {
                me.word().alive()?
            }
            let found = self.space.layout.read(at, me, |layout, _| {
                next = None;
                for (looked, (start, mapping)) in layout.each_from(from).enumerate() {
                    let part = mapping.part(start);
                    if looked == IN_ONE_LOOK && !wrong!(ASearchIsOnePiece) {
                        next = Some(start);
                        if wrong!(ASearchLooksTwice) {
                            like(&part);
                        }
                        if wrong!(ASearchSkipsOne) {
                            next = UserVa::new(part.range.end())
                        }
                        break;
                    }
                    if like(&part) {
                        return Some(part);
                    }
                }
                None
            });
            if found.is_some() {
                return Ok(found);
            }
            if next.is_some() {
                gives_way(at, me)
            }
        }
        Ok(None)
    }
    /// The lowest page of `range` that the space has: somebody has touched it, or had before a fork. It looks at each page below
    /// that, but not where nobody has touched any of 2 MiB.
    pub fn lowest_page(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Option<UserVa> {
        let space = self.space;
        space
            .layout
            .read(at, me, |layout, _| layout.front.lowest(range))
    }
    /// Whatever was in `range` is gone, and this is there. It takes addresses, and no memory for pages: each comes with its
    /// first touch. If it can't have the rights that it asks for, it's `Refused`.
    ///
    /// Only a kill can stop it in the middle. Without memory for the list of mappings, or for a list of its own for pages that
    /// another space has too, nothing has changed.
    pub fn map(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
        new: NewMapping<S>,
    ) -> Result<(), MapError> {
        let most = new.what.most();
        let rights = new.rights.filter(|_| most.is_some());
        let cant_be = new.what.cant_be_yet() && !wrong!(APrivateWriteIsEverybodys);
        if cant_be || !within(rights, most) {
            return Err(MapError::Refused);
        }
        if let Some((file, _)) = new.what.file() {
            file.is_mapped(at)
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
    /// The mapping that ends where `behind` starts goes on to the end of that. It's `Refused` if none ends there, or if anything is
    /// mapped in `behind`. Without memory nothing has changed.
    pub fn extend(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        behind: VaRange,
    ) -> Result<(), MapError> {
        let behind = whole(behind.start, behind.pages).ok_or(MapError::Refused)?;
        let like = self.space.layout.read(at, me, |layout, _| {
            let last = UserVa::new(behind.start.get().checked_sub(PAGE as u64)?)?;
            let (start, mapping) = layout.at(last)?;
            let ends_here = end_of(start, mapping.pages) == behind.start.get();
            let is_free = layout.first_in(behind).is_none();
            (ends_here && is_free).then(|| mapping.cut(mapping.pages, behind.pages))
        });
        let mut new = like.ok_or(MapError::Refused)?;
        new.is_touched = false;
        #[cfg(carrick_planted)]
        if wrong!(AGrownPartIsOld) {
            let mut rooms = Rooms::of_places(at, 1)?;
            self.space.layout.write(at, me, |layout, _| {
                layout.put(&mut rooms, behind.start, new)
            });
            return Ok(());
        }
        // The two are alike, so they are one.
        self.space.go_over(at, me, behind, Becomes::New(new))
    }
    /// From now on `to` shows the same pages as the mapping at `start`, from there on. Whatever was in `to` is gone. Behind the end of
    /// the mapping it goes on in the object.
    ///
    /// It's `Refused` if the mapping isn't shared, or if `to` has its first page.
    pub fn map_again(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        start: UserVa,
        to: VaRange,
    ) -> Result<(), MapError> {
        let its = self.space.layout.read(at, me, |layout, _| {
            layout.at(start)?;
            let its = layout.goes_on_from(start, to.pages);
            let is_in = to.start <= start && start.get() < to.end();
            (its.what.shows() == Shows::Shared && !is_in).then_some(its)
        });
        let mut new = its.ok_or(MapError::Refused)?;
        new.is_touched = false;
        self.space.go_over(at, me, to, Becomes::New(new))
    }
    /// What is mapped in `from` is in `to` when it returns, with its pages, and with none behind them if `to` is longer. No page
    /// is copied. Whatever was in `to` is gone. A thread that touches either place meanwhile waits.
    ///
    /// It's `Refused` if `from` isn't all in one mapping, or if `to` is shorter, or if the two overlap. Without memory, or if a kill
    /// comes before the first page has moved, `from` is as it was, and nothing is in `to`. A kill that comes later doesn't stop it.
    pub fn relocate(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        from: VaRange,
        to: VaRange,
        leaves: Leaves,
    ) -> Result<(), MapError> {
        let moves = Moves::new(from, to).ok_or(MapError::Refused)?;
        self.space.relocate(at, me, moves, leaves)
    }
    /// Whatever is mapped in `range` is gone when it returns, on every CPU too, and so is all memory that was only for that.
    /// Nothing need be there.
    ///
    /// Only a kill can stop it in the middle. Without memory nothing has changed. It needs some only if a mapping is cut, because
    /// then the list gets longer. Pages that another space has too need none: at worst they stay in the list that both have,
    /// where nobody sees them (`Rooms::lists`).
    pub fn unmap(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Result<(), MapError> {
        self.space.go_over(at, me, range, Becomes::Free)
    }
    /// The pages in `range` go, on every CPU too, and what is mapped stays, as touched as it was. The next touch finds what the
    /// mapping begins with: zeros, or the page of its object. Holes don't matter.
    ///
    /// Only a kill can stop it in the middle. Without memory nothing has changed. It needs some only if another space has a list with
    /// pages in `range` and with others too.
    pub fn forget(
        &mut self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> Result<(), MapError> {
        self.space.go_over(at, me, range, Becomes::Forgotten)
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
/// What is at the old place of a mapping that has moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leaves {
    Nothing,
    /// One like it. All its pages have moved, so each shows zeros until somebody touches it again. The mapping itself still counts as
    /// touched.
    Zeros,
}
