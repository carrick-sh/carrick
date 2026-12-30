//! Memory for whatever is smaller than a page, by size. Everything that allocates takes from here or
//! from the frames, so one place can check it all.
use crate::{
    Frames, NoMemory, Pocket, Sys, TakeError,
    frames::{Got, Need, NotAtOnce, Run, may_run_out, on_its_way},
    free_list::{FreeList, check_poison, poison},
};
use carrick_arch::{Arch, Frame, PAGE};
use carrick_sync::{At, AtomU64, Drain, Errand, HeapL, Law, Level, Locked, MayAllocate, MaySleep};
use carrick_wire::{Count, check, must, wrong};
use core::{
    alloc::Layout, array, cell::Cell, marker::PhantomData, mem::ManuallyDrop, ptr::NonNull,
    sync::atomic::Ordering::Relaxed,
};

const SMALLEST: usize = 64;
/// 64, 128 and so on up to 4,096 bytes.
const SIZES: usize = 7;
/// So many pages of each size stay when nobody has a piece of them. Otherwise somebody who takes one piece and gives it
/// back, again and again, could take a page from the frames each time.
const STAY: usize = 4;

/// Pages, each cut into pieces of one size. In the frame table, a page is shared by the heap and by each piece that is out.
/// So the heap sees when it's the only one left, and gives the page back.
pub(crate) struct Heap<S: Sys> {
    spare: [Locked<Spare, HeapL, S>; SIZES],
    /// The sizes that have a spare piece: [`Sizes`]. Each bit changes only under its size's lock.
    spare_sizes: S::U64,
}
struct Spare {
    pieces: FreeList,
    /// How many pages are cut into them.
    ///
    /// Bare: a count of pages.
    pages: usize,
    /// How many of those have all their pieces here.
    ///
    /// Bare: a count of pages.
    whole: usize,
    /// How many of their pieces somebody has.
    ///
    /// Bare: a count of pieces.
    out: usize,
}
impl Law for Spare {
    /// Nothing waits for memory here.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Spare {
    /// The piece is spare again. If nobody has a piece of its page any more, and enough such pages are here, the page isn't the heap's from now
    /// on, and this says which it is.
    ///
    /// # Safety
    /// It was out, has this size, and nobody uses it.
    unsafe fn gets<S: Sys>(&mut self, piece: NonNull<u8>, size: Size) -> Option<Frame> {
        let frames = &S::memory().frames;
        let page = frames.frame_at(piece);
        // SAFETY: the caller's.
        unsafe { self.pieces.push(piece) }
        let out = self.out.checked_sub(1);
        self.out = must(out, "PAGE: a piece came back that wasn't out");
        check(!frames.let_go(page), "PAGE: a piece without a page");
        if frames.is_shared(page) {
            return None;
        }
        if self.whole < STAY || wrong!(AnEmptyPageStays) {
            self.whole += 1;
            return None;
        }
        if !wrong!(AnEmptyPageGoesLater) {
            // SAFETY: the table says that only the heap has it.
            unsafe { self.lose::<S>(S::A::window(page), size) }
        }
        Some(page)
    }
    /// The page isn't the heap's any more. That takes no longer than to cut one.
    ///
    /// # Safety
    /// It was cut into pieces of this size, and all of them are here.
    unsafe fn lose<S: Sys>(&mut self, page: NonNull<u8>, size: Size) {
        self.pages -= 1;
        for i in (0..PAGE).step_by(size.bytes()) {
            if !wrong!(NobodyCountsAPageThatGoes) {
                S::step()
            }
            // SAFETY: the caller's.
            unsafe { self.pieces.unlink(page.add(i)) }
        }
    }
}

/// How many pieces of the heap, all of one size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pieces(pub usize);
/// The pieces in a CPU's [`Pocket`](crate::Pocket). Each is its page's owner, and `Spare::out` counts it.
pub(crate) struct Few([OfOneSize; SIZES]);
struct OfOneSize {
    pieces: FreeList,
    many: Pieces,
}
impl Few {
    pub(crate) const NONE: Few = Few([const {
        OfOneSize {
            pieces: FreeList::new(),
            many: Pieces(0),
        }
    }; SIZES]);
    pub(crate) fn is_empty(&self) -> bool {
        self.0.iter().all(|of| of.many == Pieces(0))
    }
    fn of(&mut self, size: Size) -> &mut OfOneSize {
        must(self.0.get_mut(usize::from(size.0)), "no such size")
    }
}
impl OfOneSize {
    /// The last that came. It's the most likely to be in a cache.
    fn pop(&mut self) -> Option<NonNull<u8>> {
        let piece = self.pieces.pop()?;
        self.many.0 -= 1;
        Some(piece)
    }
    /// # Safety
    /// It is a piece of this size, and nobody uses it.
    unsafe fn push(&mut self, piece: NonNull<u8>) {
        // SAFETY: the caller's. The smallest one has room for a link.
        unsafe { self.pieces.push(piece) }
        self.many.0 += 1
    }
}

/// A size that the heap has.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Size(u8);
impl Size {
    fn each() -> impl Iterator<Item = Size> {
        (0..).map(Size).take(SIZES)
    }
    /// `None` if it needs more than a page. A piece is aligned to its own size.
    pub(crate) const fn of(what: Layout) -> Option<Size> {
        let mut size = Size(0);
        while size.bytes() < what.size() || size.bytes() < what.align() {
            size.0 += 1;
            if size.0 as usize == SIZES {
                return None;
            }
        }
        Some(size)
    }
    /// Bare: a count of bytes.
    pub(crate) const fn bytes(self) -> usize {
        SMALLEST << self.0
    }
}
/// Some of the sizes that the heap has, as a bit for each.
#[derive(Clone, Copy)]
pub(crate) struct Sizes(u64);
impl Sizes {
    pub(crate) const NONE: Sizes = Sizes(0);
    fn of(Size(size): Size) -> Sizes {
        Sizes(1 << size)
    }
    pub(crate) fn has(self, size: Size) -> bool {
        self.0 & Sizes::of(size).0 != 0
    }
}

impl<S: Sys> Heap<S> {
    pub(crate) fn new() -> Heap<S> {
        Heap {
            spare: array::from_fn(|_| {
                Locked::new(Spare {
                    pieces: FreeList::new(),
                    pages: 0,
                    whole: 0,
                    out: 0,
                })
            }),
            spare_sizes: S::U64::new(0),
        }
    }
    /// Of each size, as many are out or spare as there is room for in its pages. And no page stays without need.
    pub(crate) fn check(
        &self,
        at: &mut At<'_, Drain>,
        frames: &Frames<S>,
    ) -> Result<(), &'static str> {
        for (size, spare) in Size::each().zip(&self.spare) {
            let each = PAGE / (SMALLEST << size.0);
            spare.with(at, |spare, _| {
                let mut in_whole = 0;
                let n = spare.pieces.walk(|piece| {
                    in_whole += usize::from(!frames.is_shared(frames.frame_at(piece)));
                    Ok(())
                })?;
                if n + spare.out != spare.pages * each {
                    return Err("PAGE: a piece of the heap got lost");
                }
                if in_whole != spare.whole * each || spare.whole > STAY {
                    return Err("PAGE: the heap keeps a page that nobody needs");
                }
                if (n == 0) == self.spare_sizes().has(size) {
                    return Err("PAGE: the heap's note of its spare pieces is wrong");
                }
                Ok(())
            })?
        }
        Ok(())
    }
    /// It holds anything, because whoever had it last didn't clean up.
    pub(crate) fn take<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        from: &Frames<S>,
        size: Size,
        need: Need,
    ) -> Result<Piece<S>, TakeError> {
        if !wrong!(APieceComesUnasked) {
            may_run_out::<S>()?
        }
        from.empties_as_without_memory(at);
        self.take_asked(at, from, size, need)
    }
    /// The same if there is one right now, for whoever has a space's list.
    pub(crate) fn take_at_once<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        from: &Frames<S>,
        size: Size,
    ) -> Result<Piece<S>, NotAtOnce> {
        may_run_out::<S>()?;
        let piece = match self.spare_piece(at, from, size) {
            Some(piece) => piece,
            None => {
                let run = from.one_at_once(at, Some(size))?;
                self.cut(at, from, size, run)
            }
        };
        Ok(Heap::goes_out(piece, size))
    }
    /// There was none at once, and now its taker has let go of the list.
    pub(crate) fn take_after<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        from: &Frames<S>,
        size: Size,
        why: NotAtOnce,
    ) -> Result<Piece<S>, TakeError> {
        why.may_come()?;
        self.take_asked(at, from, size, Need::CanDoWithout)
    }
    fn take_asked<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        from: &Frames<S>,
        size: Size,
        need: Need,
    ) -> Result<Piece<S>, TakeError> {
        let piece = match self.spare_piece(at, from, size) {
            Some(piece) => piece,
            None => {
                // It may have waited for what was on its way back, and that was a piece.
                let again = |at: &mut At<'_, H>| {
                    (!wrong!(NobodyLooksForAPieceAgain))
                        .then(|| self.spare_piece(at, from, size))
                        .flatten()
                };
                match from.take_one_or(at, need, size, again)? {
                    Got::Run(run) => self.cut(at, from, size, run),
                    Got::Instead(piece) => piece,
                }
            }
        };
        Ok(Heap::goes_out(piece, size))
    }
    /// It was spare, or is the first of a new page.
    fn goes_out(piece: NonNull<u8>, size: Size) -> Piece<S> {
        // SAFETY: it was spare, and now it's ours.
        unsafe { check_poison(piece, size.bytes()) };
        S::count(Count::PieceOut);
        Piece {
            at: piece,
            size,
            from: PhantomData,
        }
    }
    fn spare_piece<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        from: &Frames<S>,
        size: Size,
    ) -> Option<NonNull<u8>> {
        let mine = S::with_pocket(|its| its.pieces.of(size).pop()).flatten();
        if mine.is_some() {
            return mine;
        }
        self.changes(at, size, |spare| {
            let piece = spare.pieces.pop()?;
            spare.out += 1;
            let page = from.frame_at(piece);
            spare.whole -= usize::from(!from.is_shared(page));
            from.has_a_piece_out(page);
            Some(piece)
        })
    }
    /// This new page. One piece is for the caller, and the others are spare.
    fn cut<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        from: &Frames<S>,
        size: Size,
        run: Run<S>,
    ) -> NonNull<u8> {
        let frame = run.into_first();
        let page = S::A::window(frame);
        // SAFETY: a new page, and nobody else's.
        unsafe { poison(page, PAGE) };
        let end = if wrong!(CutLosesAPiece) {
            PAGE - size.bytes()
        } else {
            PAGE
        };
        self.changes(at, size, |spare| {
            spare.pages += 1;
            spare.out += 1;
            from.has_a_piece_out(frame);
            for i in (size.bytes()..end).step_by(size.bytes()) {
                // SAFETY: as above.
                unsafe { spare.pieces.push(page.add(i)) }
            }
        });
        from.has_cut(at);
        page
    }
    /// # Safety
    /// `piece` came from `take` with the same size, and nobody uses it any more.
    pub(crate) unsafe fn give(&self, at: &mut At<'_, Drain>, piece: NonNull<u8>, size: Size) {
        // SAFETY: the caller's.
        unsafe { poison(piece, size.bytes()) };
        S::count(Count::PieceBack);
        // SAFETY: the caller's.
        if unsafe { self.pockets_it(at, piece, size) } {
            return;
        }
        // SAFETY: the caller's.
        let goes = self.changes(at, size, |spare| unsafe { spare.gets::<S>(piece, size) });
        if let Some(page) = goes {
            if wrong!(AnEmptyPageGoesLater) {
                // SAFETY: none. That's the mistake: somebody may have taken a piece meanwhile.
                self.changes(at, size, |spare| unsafe {
                    spare.lose::<S>(S::A::window(page), size)
                })
            }
            // SAFETY: `cut` took it alone, and nobody has any of it now.
            drop(unsafe { Run::<S>::from_first(page) })
        }
    }
    /// True if the piece stays with this CPU, without a lock. As for a page, that needs only this CPU's bit, and room. If there is none, half
    /// of those that are there go back in one hold.
    ///
    /// # Safety
    /// As for [`give`](Heap::give).
    unsafe fn pockets_it(&self, at: &mut At<'_, Drain>, piece: NonNull<u8>, size: Size) -> bool {
        let most = S::pocket_size().pieces;
        let many = |its: &mut Pocket<S>| its.takes_pieces().then(|| its.pieces.of(size).many);
        let Some(many) = S::with_pocket(many).flatten() else {
            return false;
        };
        if most == Pieces(0) || wrong!(EachPieceGoesToAll) {
            return false;
        }
        if many >= most && !wrong!(APocketOfPiecesIsNeverFull) {
            if wrong!(AFullPocketTakesNoPiece) {
                return false;
            }
            let half = Pieces(most.0.div_ceil(2));
            let goes = if wrong!(AFullPocketGivesAllPieces) {
                many
            } else {
                half
            };
            self.takes_back(at, size, goes)
        }
        // SAFETY: the caller's.
        S::with_pocket(|its| unsafe { its.pieces.of(size).push(piece) });
        true
    }
    /// All pieces of this CPU's pocket are the heap's again. The pages that nobody has a piece of any more are on this CPU's list then.
    pub(crate) fn empties_pocket(&self, at: &mut At<'_, Drain>) {
        for size in Size::each() {
            if let Some(many) = S::with_pocket(|its| its.pieces.of(size).many)
                && many > Pieces(0)
            {
                self.takes_back(at, size, many)
            }
        }
    }
    /// So many of this CPU's pocket, in one hold.
    fn takes_back(&self, at: &mut At<'_, Drain>, size: Size, many: Pieces) {
        self.changes(at, size, |spare| {
            for _ in 0..many.0 {
                let Some(piece) = S::with_pocket(|its| its.pieces.of(size).pop()).flatten() else {
                    break;
                };
                // SAFETY: it was in the pocket, so nobody uses it.
                if let Some(page) = unsafe { spare.gets::<S>(piece, size) } {
                    // SAFETY: as in `give`. This only puts it on this CPU's list.
                    drop(unsafe { Run::<S>::from_first(page) })
                }
            }
        })
    }
    /// The sizes that have a spare piece. Whoever says under the lock of the free frames that its list or its pocket is empty has put its
    /// pieces here before that. So whoever asks in that hold, or in a later one, sees them.
    pub(crate) fn spare_sizes(&self) -> Sizes {
        Sizes(self.spare_sizes.load(Relaxed))
    }
    /// One hold, after which [`spare_sizes`](Heap::spare_sizes) is right again.
    fn changes<L: Level, R>(
        &self,
        at: &mut At<'_, L>,
        size: Size,
        f: impl FnOnce(&mut Spare) -> R,
    ) -> R {
        self.spare(size).with(at, |spare, _| {
            let was_empty = spare.pieces.is_empty();
            let done = f(spare);
            match (was_empty, spare.pieces.is_empty()) {
                (true, false) => self.spare_sizes.set_bits(Sizes::of(size).0, Relaxed),
                (false, true) => self.spare_sizes.clear_bits(Sizes::of(size).0, Relaxed),
                _ => (),
            }
            done
        })
    }
    fn spare(&self, size: Size) -> &Locked<Spare, HeapL, S> {
        must(self.spare.get(usize::from(size.0)), "no such size")
    }
}

/// A piece of the heap with one owner. Dropped, it goes back at the next drain point.
pub(crate) struct Piece<S: Sys> {
    at: NonNull<u8>,
    size: Size,
    from: PhantomData<fn() -> S>,
}
// SAFETY: it is plain memory, with one owner.
unsafe impl<S: Sys> Send for Piece<S> {}
// SAFETY: a shared one only tells where it is.
unsafe impl<S: Sys> Sync for Piece<S> {}
impl<S: Sys> Piece<S> {
    pub(crate) fn at(&self) -> NonNull<u8> {
        self.at
    }
    /// Its owner keeps the memory from now on.
    pub(crate) fn into_raw(self) -> NonNull<u8> {
        ManuallyDrop::new(self).at
    }
}
impl<S: Sys> Drop for Piece<S> {
    /// It takes no token, because `Drop` has none.
    fn drop(&mut self) {
        if wrong!(APieceIsForgotten) {
            return;
        }
        /// What a dead piece says about itself, in its own first bytes.
        #[repr(C)]
        struct Dead {
            errand: Errand,
            size: Size,
        }
        const { check(size_of::<Dead>() <= SMALLEST, "a dead piece can't say so") };
        unsafe fn give_back<S: Sys>(dead: NonNull<Errand>, at: &mut At<'_, Drain>) {
            // SAFETY: it was written below, and an errand runs once.
            unsafe {
                let size = dead.cast::<Dead>().as_ref().size;
                S::memory().heap.give(at, dead.cast(), size)
            }
        }
        let errand = Errand {
            next: Cell::new(None),
            run: give_back::<S>,
        };
        let dead = self.at.cast::<Dead>();
        // SAFETY: it had one owner, who has just let go. `push` doesn't sleep.
        unsafe {
            dead.write(Dead {
                errand,
                size: self.size,
            });
            on_its_way::<S>(dead.cast())
        }
    }
}

/// Memory of any size up to 2 MiB, with one owner. Dropped, it goes back at the next drain point.
pub(crate) enum Room<S: Sys> {
    Piece(Piece<S>),
    /// More than a page.
    Run(Run<S>),
}
impl<S: Sys> Room<S> {
    /// It holds anything.
    pub(crate) fn new<H: MayAllocate>(at: &mut At<'_, H>, what: Layout) -> Result<Self, TakeError> {
        Self::new_as(at, what, Need::CanDoWithout)
    }
    pub(crate) fn new_as<H: MayAllocate>(
        at: &mut At<'_, H>,
        what: Layout,
        need: Need,
    ) -> Result<Self, TakeError> {
        let memory = S::memory();
        if let Some(size) = Size::of(what) {
            return Ok(Room::Piece(memory.heap.take(
                at,
                &memory.frames,
                size,
                need,
            )?));
        }
        let frames = what.size().max(what.align()).div_ceil(PAGE);
        let n = frames.next_power_of_two().trailing_zeros();
        let n = u8::try_from(n).map_err(|_| NoMemory)?;
        may_run_out::<S>()?;
        Ok(Room::Run(memory.frames.take_run(at, n, need)?))
    }
    /// Its owner keeps the memory for as long as the machine lives. So it isn't out.
    pub(crate) fn keep(self) -> NonNull<u8> {
        if let Room::Piece(_) = self {
            S::count(Count::PieceBack)
        }
        ManuallyDrop::new(self).at()
    }
    pub(crate) fn at(&self) -> NonNull<u8> {
        match self {
            Room::Piece(piece) => piece.at,
            Room::Run(run) => S::A::window(run.first()),
        }
    }
    /// Bare: a count of bytes.
    pub(crate) fn bytes(&self) -> usize {
        match self {
            Room::Piece(piece) => piece.size.bytes(),
            Room::Run(run) => run.frames() * PAGE,
        }
    }
}
