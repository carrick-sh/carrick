//! Pages that came with another one, and that maybe nobody has used. Whatever is still zeros goes back before anybody hears that there is
//! no memory.
//!
//! A touch in order brings the pages behind it too ([`Layout::new_pages`]), and nobody knows whether the program will ever need them. If
//! that weren't mended, a program that fits into memory without them could be killed with them. So each such page has a note in its list
//! ([`PageSlot::unused`]), and whoever finds no memory looks through all spaces for it first. A page is looked at once: if it has a byte
//! that isn't 0, somebody has used it, and it loses the note.
//!
//! **No program can tell.** Where a page of zeros was, there is nothing afterwards, and the next touch brings a page of zeros. No CPU has
//! to say which pages were used: a guest of a Mac's hypervisor can't hear that (machine.md, "Limits of the backends").
//!
//! A CPU may write to the page at any time until its entry is out and every CPU has flushed. So only a look after that says that it's
//! still zeros. The space's list is held alone from the first look to the last, and whoever touches the page meanwhile waits for it.
//!
//! **Whoever is refused has seen them all.** A look lets go of the list between two turns, and meanwhile pages may come to where it has
//! been: with a touch, or with a move. Each time that they do, a count goes up in the same hold ([`CameAlong`]). So the look hears of it
//! in the end, and nobody is refused before another one.
//!
//! **A page with the note has one owner.** Otherwise it couldn't go back, because that would bring no memory, and it could as soon as the
//! other owner lets go of it: somebody would have to hear of that. So a fork settles each block just before its child gets the list. What
//! is still zeros goes back, whatever has been used loses its note, and then no page there is one of these any more. Nothing else
//! gives a page a second owner, and only a [`Settled`] list can get one. The program has other threads, and their touches wait
//! until the fork is over. So no new page comes to a block that is settled already. If the fork finds no memory, it looks like
//! everybody else. No page of its own program is one that only its half-made child keeps from going back.
//!
//! **And a look comes to an end.** It goes from the newest space to the oldest, so it never meets one that was made after it began, however
//! many children a program has one after the other.
//!
//! Several CPUs may look at the same time. Whoever comes to a space second finds no note where the first one was. But the first one's CPU
//! has said by then that it gives memory, so the second one waits for that in line.
#![expect(
    clippy::disallowed_types,
    reason = "a program may write to the page while somebody reads it"
)]
use super::*;
use crate::frames::{CameAlong, Memory};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Once so many have gone back, whoever needs memory tries again.
const ENOUGH: Pages = Pages(SLOTS);

/// What whoever has looked for such pages knows.
pub(crate) enum Looked {
    /// Some have gone back, so there may be memory now.
    GaveBack,
    /// Somebody has used each of them that there were at that count.
    AllAreUsed(CameAlong),
    /// It was killed before it had seen them all.
    IsKilled,
}
/// The list of a block in which nobody has to look at a page any more. So a second space may have it, or its pages.
///
/// Only [`Block::settled`] makes one, and it borrows the block. So it can't outlive the hold of the space's list in which somebody asked, and
/// nothing comes to the block between that and the use. Whoever lets go of the list has to ask again. The scenario `a_touch_beside_a_fork`
/// in `carrick-kernel` has a fork and another thread's touch in every order.
pub(crate) struct Settled<'a, S: Sys>(&'a List<S>);
impl<'a, S: Sys> Settled<'a, S> {
    pub(crate) fn list(&self) -> &'a List<S> {
        self.0
    }
}
/// Where a look goes on: at this turn of this block.
#[derive(Clone, Copy)]
struct Turn(
    BlockNr,
    /// Bare: which of the turns of a block, from 0 on.
    usize,
);
/// What somebody has found out about a turn.
struct Settles {
    /// So many pages had a note.
    had: Pages,
    /// And so many of them go back, because nobody has used them.
    gone: Pages,
}
impl Settles {
    /// For a page of zeros somebody reads all of it twice, and its entry goes. Most used ones say so in their first word.
    ///
    /// Bare: a count of steps.
    fn steps(&self) -> usize {
        self.gone.0 + self.had.0.div_ceil(8)
    }
}
/// What a hold of a space's list has found.
enum Next {
    HasSome(Turn),
    /// Nothing yet, and it goes on there.
    GoesOn(Turn),
}
/// Whether a reclaim look may check `left_behind` turns right now.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftBehind {
    /// No `mremap` move is halfway, so unmapped slots may be reclaimed.
    Check,
    /// A move is halfway, so `left_behind` turns wait until `arrive` finishes.
    Skip,
}
/// So many blocks are looked at in one hold at most. Most have no such page.
const IN_ONE_HOLD: usize = 16;

impl<S: Sys> Memory<S> {
    /// Gives back pages that nobody has used, whichever space has them. A kill ends it.
    ///
    /// It isn't a part of its caller's frame, because hardly anybody comes here.
    #[inline(never)]
    pub(crate) fn gives_back_unused(&self, at: &mut At<'_, ChangeL>) -> Looked {
        let (seen, some_are_left) = self.frames.may_have_unused(at);
        if !some_are_left || wrong!(NobodyLooksForUnusedPages) {
            return Looked::AllAreUsed(seen);
        }
        S::with_me(|me, _| self.goes_over_all(at, me, seen)).unwrap_or(Looked::IsKilled)
    }
    fn goes_over_all(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        seen: CameAlong,
    ) -> Looked {
        let mut gone = Pages(0);
        let mut last: Option<Ref<Space<S>>> = None;
        let ended = loop {
            let (spaces, at) = (&S::memory().spaces, &mut *at);
            let next = if wrong!(ALookMeetsWhatCameLater) {
                spaces.after(&mut at.lend(), last.as_ref())
            } else {
                spaces.before(&mut at.lend(), last.as_ref())
            };
            let Some(space) = next else {
                break Looked::AllAreUsed(seen);
            };
            // It has one space at a time. The one before may be a refused program's, and then all in line for memory wait until it has
            // gone. One of them may be a fork, which has the next one's list all the while.
            if !wrong!(ALookKeepsTheSpaceBefore) {
                drop(last.take())
            }
            let went = space.gives_back_unused(at, me, &mut gone);
            if went.is_err() {
                break Looked::IsKilled;
            }
            if gone >= ENOUGH {
                break Looked::GaveBack;
            }
            last = Some(space);
            if wrong!(OnlyTheFirstSpaceGivesBack) {
                break Looked::AllAreUsed(seen);
            }
        };
        if let Looked::AllAreUsed(seen) = ended {
            self.frames.has_no_unused(at, seen)
        }
        if gone > Pages(0) {
            // They're on their way back on this CPU, and somebody waits for them.
            S::pauses(at);
            return Looked::GaveBack;
        }
        ended
    }
}
impl<S: Sys> Space<S> {
    /// One turn in each hold of the list, or a few blocks without such a page. After as many holds as 2 MiB have turns, it's the others'
    /// turn.
    pub(super) fn gives_back_unused(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        gone: &mut Pages,
    ) -> Result<(), Killed> {
        let mut next = Some(Turn(BlockNr(0), 0));
        let mut turns = 0;
        while let Some(from) = next {
            if !wrong!(TheKilledLookOn) {
                goes_on(me)?
            }
            next = self.layout.write(at, me, |layout, at| {
                let left_behind = if layout.moves.is_some() && !wrong!(ALeftBehindScanIgnoresMoves)
                {
                    LeftBehind::Skip
                } else {
                    LeftBehind::Check
                };
                let mut skipped = false;
                let found = layout.front.next_unused(from, left_behind, &mut skipped);
                if skipped && let Some(moves) = &mut layout.moves {
                    moves.skipped_left_behind = true;
                }
                Some(match found? {
                    Next::HasSome(found) => {
                        gone.0 += self.settles(at, layout, found, left_behind).gone.0;
                        let Turn(nr, turn) = found;
                        Turn(nr, turn + 1)
                    }
                    Next::GoesOn(from) => from,
                })
            });
            if *gone >= ENOUGH {
                break;
            }
            turns += 1;
            if turns % (SLOTS / AT_ONCE) == 0 && !wrong!(ALookKeepsItsCpu) {
                S::pauses(at)
            }
        }
        Ok(())
    }
    /// For a fork. A turn of this block may have unused or unshared left-behind pages, and has none after this.
    /// Says how many steps that was.
    ///
    /// Bare: a count of steps.
    pub(super) fn settles_one(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        nr: BlockNr,
    ) -> usize {
        let turn =
            must(layout.front.blocks.get(&nr), NO_SLOT).first_candidate(0, LeftBehind::Check);
        let steps = turn.map_or(0, |turn| {
            self.settles(at, layout, Turn(nr, turn), LeftBehind::Check)
                .steps()
        });
        if wrong!(AForkSettlesInOneHold) {
            0
        } else {
            steps
        }
    }
    /// Which pages of this turn are left behind (unmapped) or unused? They go back, and the others lose their note.
    fn settles(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        Turn(nr, turn): Turn,
        left_behind: LeftBehind,
    ) -> Settles {
        let mut had = Pages(0);
        let mut gone = Pages(0);
        if left_behind == LeftBehind::Check && layout.front.has_left_behind_at(nr, turn) {
            let reclaimed = Self::reclaim_left_behind(layout, Turn(nr, turn));
            had.0 += reclaimed.had.0;
            gone.0 += reclaimed.gone.0;
        }
        if !layout.front.has_unused_at(nr, turn) {
            return Settles { had, gone };
        }
        let pages = VaRange {
            start: page_of(nr.range(), turn * AT_ONCE),
            pages: Pages(AT_ONCE),
        };
        // While the program goes on. What has been used stays where it is, and nobody has to flush for it.
        let (unused_had, zeros) = layout.front.first_look(pages);
        had.0 += unused_had.0;
        layout.front.settled(nr, turn);
        if !zeros.contains(&true) {
            return Settles { had, gone };
        }
        self.nobody_reaches(at, layout, pages, &zeros);
        // From here on only we can reach them.
        let places = layout.front.slots_mut(pages).iter_mut().zip(&zeros);
        for (slot, _) in places.filter(|(_, zeros)| **zeros) {
            let is_still = slot.frame().is_some_and(is_zeros::<S>);
            if is_still || wrong!(OnlyTheFirstLookCounts) {
                *slot = PageSlot::empty();
                gone.0 += 1
            } else {
                slot.is_used()
            }
        }
        Settles { had, gone }
    }
    /// Drops every page in this unshared turn that no mapping reaches, and clears its `left_behind` bit.
    /// Their PTEs were already cleared and flushed when unmapped, so no shootdown is needed.
    fn reclaim_left_behind(layout: &mut Layout<S>, Turn(nr, turn): Turn) -> Settles {
        let pages = VaRange {
            start: page_of(nr.range(), turn * AT_ONCE),
            pages: Pages(AT_ONCE),
        };
        let mut mapped = [false; AT_ONCE];
        let end = pages.end();
        let mut next = Some(pages.start);
        while let Some(part) = next.and_then(|at| layout.part_in(VaRange::up_to(at, end))) {
            let from = index((part.range.start.get() - pages.start.get()) / PAGE as u64);
            for slot in mapped.iter_mut().skip(from).take(part.range.pages.0) {
                *slot = true;
            }
            next = UserVa::new(part.range.end()).filter(|at| at.get() < end);
        }
        let frames = &S::memory().frames;
        let mut gone = Pages(0);
        for (slot, &is_mapped) in layout.front.slots_mut(pages).iter_mut().zip(&mapped) {
            if is_mapped && !wrong!(ALeftBehindScanIgnoresMappings) {
                continue;
            }
            let Some(frame) = slot.counted() else {
                if slot.frame().is_some() {
                    *slot = PageSlot::empty();
                }
                continue;
            };
            if !frames.is_shared(frame) {
                gone.0 += 1;
            }
            *slot = PageSlot::empty();
        }
        layout.front.settled_left_behind(nr, turn);
        Settles {
            had: Pages(AT_ONCE),
            gone,
        }
    }
    /// The entries of those pages go, and every CPU flushes. A look beside a change of rights flushes for itself.
    ///
    /// It has a frame of its own, because what is on its way out is long.
    #[inline(never)]
    fn nobody_reaches(
        &self,
        at: &mut At<'_, LayoutL>,
        layout: &mut Layout<S>,
        pages: VaRange,
        which: &[bool; AT_ONCE],
    ) {
        let mut old = Shootdown::new(self);
        let mut first = 0;
        for run in which.chunk_by(|one, next| one == next) {
            if run.first() == Some(&true) {
                let run = VaRange {
                    start: page_of(pages, first),
                    pages: Pages(run.len()),
                };
                self.change_turn(at, &mut layout.front, run, To::Gone, &mut old);
                if layout.is_ahead && !wrong!(ALookBesideAChangeDoesntFlush) {
                    old.flushes(run)
                }
            }
            first += run.len()
        }
        if wrong!(NobodyFlushesForUnusedPages) {
            old.pretend()
        } else {
            old.release(at)
        }
    }
}
/// It's one of ours, or we hold it. A program may still write to it, and then this says what it was at some time since it began.
///
/// A used page usually says so in its first word, or in its last one if it's part of a stack.
fn is_zeros<S: Sys>(frame: Frame) -> bool {
    // SAFETY: a frame that has an owner as long as the list is held, and all its uses are atomic, or a program's.
    let words = unsafe {
        S::A::window(frame)
            .cast::<[AtomicU64; PAGE / size_of::<u64>()]>()
            .as_ref()
    };
    let is_zero = |word: &AtomicU64| word.load(Relaxed) == 0;
    let [first, .., last] = words;
    is_zero(first)
        && is_zero(last)
        && (words.iter().all(is_zero) || wrong!(TheEndsOfAPageAreEnough))
}

impl<S: Sys> Block<S> {
    pub(super) fn new(list: List<S>) -> Block<S> {
        Block {
            list,
            is_open: false,
            unused: 0,
            left_behind: 0,
        }
    }
    /// Shares a block that has `left_behind` bits only if another space still has its list too (preserving `MARKED`
    /// and copying `left_behind`). Returns `None` if this space is now alone so the fork settles `left_behind` first.
    pub(super) fn share_if_shared(&self) -> Option<Block<S>> {
        let settled = must(self.settled(), TWO_OWNERS);
        let list = List::share_if_shared(&settled)?;
        Some(Block {
            list,
            is_open: false,
            unused: 0,
            left_behind: if wrong!(AChildForgetsLeftBehind) {
                0
            } else {
                self.left_behind
            },
        })
    }
    /// Bare: which of the turns of a block.
    pub(super) fn has_unused(&mut self, turn: usize) {
        self.unused |= 1 << turn
    }
    /// Bare: one bit for each turn.
    pub(super) fn note_left_behind(&mut self, bits: u8) {
        self.left_behind |= bits
    }
    /// Maybe: a look has gone by since, or they have moved away.
    pub(super) fn has_any_unused(&self) -> bool {
        self.unused != 0
    }
    /// Maybe: a look has gone by since, or something was mapped there again.
    pub(super) fn has_any_left_behind(&self) -> bool {
        self.left_behind != 0
    }
    /// Its list, if nobody has to look at an unused page there any more.
    pub(super) fn settled(&self) -> Option<Settled<'_, S>> {
        let anyway = [wrong!(AForkSharesUnusedPages), wrong!(AForkSettlesTooEarly)].contains(&true);
        (!self.has_any_unused() || anyway).then_some(Settled(&self.list))
    }
    /// Pages have moved here, and some of them may be such pages. The notes where they were go with the next look.
    pub(super) fn notes_unused(&mut self, pages: VaRange) {
        let first = place(pages.start);
        for at in first..first + pages.pages.0 {
            if must(self.list.slots().get(at), NO_SLOT).may_be_unused() {
                self.has_unused(at / AT_ONCE)
            }
        }
    }
    /// The first turn with a candidate page (`unused`, or `left_behind` when included), from this one on.
    ///
    /// Bare: which of the turns of a block.
    fn first_candidate(&self, from: usize, left_behind: LeftBehind) -> Option<usize> {
        let mask = match left_behind {
            LeftBehind::Check => self.unused | self.left_behind,
            LeftBehind::Skip => self.unused,
        };
        (from..SLOTS / AT_ONCE).find(|turn| mask & 1 << turn != 0)
    }
}
impl<S: Sys> Front<S> {
    /// Whether some of these pages have a note. They are in one block.
    pub(super) fn has_unused(&self, pages: VaRange) -> bool {
        let block = must(self.blocks.get(&BlockNr::of(pages.start)), NO_SLOT);
        let slots = || slots_of(&block.list, pages).iter();
        block.has_any_unused() && slots().any(PageSlot::may_be_unused)
    }
    /// How many of these pages have a note, and which of those are zeros so far. All others lose it.
    fn first_look(&mut self, pages: VaRange) -> (Pages, [bool; AT_ONCE]) {
        let (mut had, mut zeros) = (Pages(0), [false; AT_ONCE]);
        for (slot, zeros) in self.slots_mut(pages).iter_mut().zip(&mut zeros) {
            if slot.may_be_unused() {
                had.0 += 1;
                *zeros = slot.frame().is_some_and(is_zeros::<S>);
                if !*zeros {
                    slot.is_used()
                }
            }
        }
        (had, zeros)
    }
    /// The next turn with such a page, from there on. It looks at so many blocks in one hold, and says where it goes on if there is
    /// nothing yet.
    fn next_unused(
        &self,
        Turn(nr, turn): Turn,
        left_behind: LeftBehind,
        skipped_left_behind: &mut bool,
    ) -> Option<Next> {
        let (mut next, mut from) = (self.block_from(nr)?, turn);
        if next != nr {
            from = 0
        }
        let most = if wrong!(ALookGoesOverAllBlocks) {
            usize::MAX
        } else {
            IN_ONE_HOLD
        };
        for _ in 0..most {
            let block = must(self.blocks.get(&next), NO_SLOT);
            if left_behind == LeftBehind::Skip
                && block.has_any_left_behind()
                && !block.list.is_shared()
            {
                *skipped_left_behind = true;
            }
            if let Some(turn) = block.first_candidate(from, left_behind)
                && !block.list.is_shared()
            {
                return Some(Next::HasSome(Turn(next, turn)));
            }
            (next, from) = (self.block_from(next.next())?, 0)
        }
        Some(Next::GoesOn(Turn(next, 0)))
    }
    /// Bare: which of the turns of a block.
    fn has_unused_at(&self, nr: BlockNr, turn: usize) -> bool {
        must(self.blocks.get(&nr), NO_SLOT).unused & 1 << turn != 0
    }
    /// Bare: which of the turns of a block.
    fn has_left_behind_at(&self, nr: BlockNr, turn: usize) -> bool {
        must(self.blocks.get(&nr), NO_SLOT).left_behind & 1 << turn != 0
    }
    /// Bare: which of the turns of a block.
    fn settled(&mut self, nr: BlockNr, turn: usize) {
        must(self.blocks.get_mut(&nr), NO_SLOT).unused &= !(1 << turn)
    }
    /// Bare: which of the turns of a block.
    fn settled_left_behind(&mut self, nr: BlockNr, turn: usize) {
        must(self.blocks.get_mut(&nr), NO_SLOT).left_behind &= !(1 << turn)
    }
    /// All in one block, whose list no other space has.
    fn slots_mut(&mut self, turn: VaRange) -> &mut [PageSlot<S>] {
        let block = self.blocks.get_mut(&BlockNr::of(turn.start));
        let slots = block.and_then(|block| block.list.slots_mut());
        let slots = slots.and_then(|slots| slots.get_mut(place(turn.start)..));
        let slots = slots.and_then(|slots| slots.get_mut(..turn.pages.0));
        must(slots, "PAGE: a list changes that another space has too")
    }
}
