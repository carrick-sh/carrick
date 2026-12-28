//! Memory for whatever is smaller than a page, by size. Everything that allocates takes from here or
//! from the frames, so one place can check it all.
use crate::{
    Frames, NoMemory, Sys,
    frames::{Got, NotAtOnce, Run, may_run_out, on_its_way},
    free_list::{FreeList, check_poison, poison},
};
use carrick_arch::{Arch, PAGE};
use carrick_sync::{At, Drain, Errand, HeapL, Law, Level, Locked, MayAllocate, MaySleep};
use carrick_wire::{Count, check, must, wrong};
use core::{
    alloc::Layout, array, cell::Cell, marker::PhantomData, mem::ManuallyDrop, ptr::NonNull,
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
    /// Trial `s`: what each of the first 8 CPUs keeps. To the rest of the heap these pieces are out.
    stash: Stash,
}
struct Stash([core::cell::UnsafeCell<[Few; SIZES]>; 8]);
struct Few {
    pieces: FreeList,
    many: usize,
}
const MOST: usize = if carrick_wire::trial(b'8') { 8 } else { 16 };
// SAFETY: each CPU uses only its own, and nothing takes a CPU away in the kernel.
unsafe impl Sync for Stash {}
impl Stash {
    fn mine<S: Sys>(&self, size: Size) -> Option<&mut Few> {
        let of = self.0.get(S::A::cpu().id.0 as usize)?;
        // SAFETY: as above, and nobody keeps the reference.
        unsafe { (*of.get()).get_mut(usize::from(size.0)) }
    }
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
    /// The page isn't the heap's any more. That takes no longer than to cut one.
    ///
    /// # Safety
    /// It was cut into pieces of this size, and all of them are here.
    unsafe fn lose(&mut self, page: NonNull<u8>, size: Size) {
        self.pages -= 1;
        for i in (0..PAGE).step_by(size.bytes()) {
            // SAFETY: the caller's.
            unsafe { self.pieces.unlink(page.add(i)) }
        }
    }
}

/// A size that the heap has.
#[derive(Clone, Copy)]
pub(crate) struct Size(u8);
impl Size {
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
            stash: Stash(array::from_fn(|_| {
                core::cell::UnsafeCell::new(array::from_fn(|_| Few {
                    pieces: FreeList::new(),
                    many: 0,
                }))
            })),
        }
    }
    /// Of each size, as many are out or spare as there is room for in its pages. And no page stays without need.
    pub(crate) fn check(
        &self,
        at: &mut At<'_, Drain>,
        frames: &Frames<S>,
    ) -> Result<(), &'static str> {
        for (size, spare) in self.spare.iter().enumerate() {
            let each = PAGE / (SMALLEST << size);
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
    ) -> Result<Piece<S>, NoMemory> {
        if !wrong!(APieceComesUnasked) {
            may_run_out::<S>()?
        }
        self.take_asked(at, from, size)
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
                let run = from.one_at_once(at)?;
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
    ) -> Result<Piece<S>, NoMemory> {
        why.may_come()?;
        self.take_asked(at, from, size)
    }
    fn take_asked<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        from: &Frames<S>,
        size: Size,
    ) -> Result<Piece<S>, NoMemory> {
        let piece = match self.spare_piece(at, from, size) {
            Some(piece) => piece,
            None => {
                // It may have waited for what was on its way back, and that was a piece.
                let again = |at: &mut At<'_, H>| {
                    (!wrong!(NobodyLooksForAPieceAgain))
                        .then(|| self.spare_piece(at, from, size))
                        .flatten()
                };
                match from.take_one_or(at, again)? {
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
        if carrick_wire::trial(b's')
            && let Some(few) = self.stash.mine::<S>(size)
        {
            if few.many == 0 {
if carrick_wire::trial(b'h') { S::count(Count::HPieceTake) }

                if carrick_wire::trial(b'c') {
                    S::count(Count::StaleRefusal)
                }
                self.spare(size).with(at, |spare, _| {
                    while few.many < MOST / 2
                        && let Some(piece) = spare.pieces.pop()
                    {
                        spare.out += 1;
                        let page = from.frame_at(piece);
                        spare.whole -= usize::from(!from.is_shared(page));
                        from.share(page);
                        // SAFETY: it is ours alone.
                        unsafe { few.pieces.push(piece) }
                        few.many += 1;
                    }
                });
            }
            let piece = few.pieces.pop()?;
            few.many -= 1;
            return Some(piece);
        }
        if carrick_wire::trial(b'h') { S::count(Count::HPieceTake) }
        self.spare(size).with(at, |spare, _| {
            let piece = spare.pieces.pop()?;
            spare.out += 1;
            let page = from.frame_at(piece);
            spare.whole -= usize::from(!from.is_shared(page));
            from.share(page);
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
        self.spare(size).with(at, |spare, _| {
            spare.pages += 1;
            spare.out += 1;
            from.share(frame);
            for i in (size.bytes()..end).step_by(size.bytes()) {
                // SAFETY: as above.
                unsafe { spare.pieces.push(page.add(i)) }
            }
        });
        page
    }
    /// # Safety
    /// `piece` came from `take` with the same size, and nobody uses it any more.
    pub(crate) unsafe fn give(&self, at: &mut At<'_, Drain>, piece: NonNull<u8>, size: Size) {
        // SAFETY: the caller's.
        unsafe { poison(piece, size.bytes()) };
        S::count(Count::PieceBack);
        if carrick_wire::trial(b's')
            && let Some(few) = self.stash.mine::<S>(size)
        {
            // SAFETY: the caller's.
            unsafe { few.pieces.push(piece) }
            few.many += 1;
            if few.many <= MOST {
                return;
            }
            return self.returns(at, few, size, MOST / 2);
        }
        // SAFETY: the caller's.
        unsafe { self.give_one(at, piece, size) }
    }
    /// Only on this measuring branch: one hold for each size of which there are some.
    pub(crate) fn empties_stash(&self, at: &mut At<'_, Drain>) -> bool {
        let mut any = false;
        for size in 0..SIZES {
            let size = Size(size as u8);
            if let Some(few) = self.stash.mine::<S>(size).filter(|few| few.many > 0) {
                self.returns(at, few, size, MOST);
                any = true;
            }
        }
        any
    }
    /// So many of a stash, in one hold.
    fn returns(&self, at: &mut At<'_, Drain>, few: &mut Few, size: Size, most: usize) {
        let frames = &S::memory().frames;
        if carrick_wire::trial(b'h') { S::count(Count::HPieceGive) }
        let mut empty: [Option<NonNull<u8>>; MOST] = [None; MOST];
        if carrick_wire::trial(b'c') {
            S::count(Count::LostTooMuch)
        }
        self.spare(size).with(at, |spare, _| {
            for gone in empty.iter_mut().take(most) {
                let Some(piece) = few.pieces.pop() else { break };
                few.many -= 1;
                let page = frames.frame_at(piece);
                // SAFETY: it is ours alone.
                unsafe { spare.pieces.push(piece) }
                spare.out -= 1;
                check(!frames.let_go(page), "PAGE: a piece without a page");
                if frames.is_shared(page) {
                    continue;
                }
                if spare.whole < STAY {
                    spare.whole += 1;
                    continue;
                }
                let start = S::A::window(page);
                // SAFETY: the table says that only the heap has it.
                unsafe { spare.lose(start, size) }
                *gone = Some(piece);
            }
        });
        for piece in empty.into_iter().flatten() {
            // SAFETY: as in `give_one`.
            drop(unsafe { Run::<S>::from_first(frames.frame_at(piece)) })
        }
    }
    /// # Safety
    /// As for `give`.
    unsafe fn give_one(&self, at: &mut At<'_, Drain>, piece: NonNull<u8>, size: Size) {
        let frames = &S::memory().frames;
        let page = frames.frame_at(piece);
        let start = S::A::window(page);
        if carrick_wire::trial(b'h') { S::count(Count::HPieceGive) }
        let goes = self.spare(size).with(at, |spare, _| {
            // SAFETY: the caller's.
            unsafe { spare.pieces.push(piece) }
            let out = spare.out.checked_sub(1);
            spare.out = must(out, "PAGE: a piece came back that wasn't out");
            check(!frames.let_go(page), "PAGE: a piece without a page");
            if frames.is_shared(page) {
                return false;
            }
            if spare.whole < STAY || wrong!(AnEmptyPageStays) {
                spare.whole += 1;
                return false;
            }
            if !wrong!(AnEmptyPageGoesLater) {
                // SAFETY: the table says that only the heap has it.
                unsafe { spare.lose(start, size) }
            }
            true
        });
        if goes {
            if wrong!(AnEmptyPageGoesLater) {
                // SAFETY: none. That's the mistake: somebody may have taken a piece meanwhile.
                self.spare(size)
                    .with(at, |spare, _| unsafe { spare.lose(start, size) })
            }
            // SAFETY: `cut` took it alone, and nobody has any of it now.
            drop(unsafe { Run::<S>::from_first(page) })
        }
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
    pub(crate) fn new<H: MayAllocate>(at: &mut At<'_, H>, what: Layout) -> Result<Self, NoMemory> {
        let memory = S::memory();
        if let Some(size) = Size::of(what) {
            return Ok(Room::Piece(memory.heap.take(at, &memory.frames, size)?));
        }
        let frames = what.size().max(what.align()).div_ceil(PAGE);
        let n = frames.next_power_of_two().trailing_zeros();
        let n = u8::try_from(n).map_err(|_| NoMemory)?;
        may_run_out::<S>()?;
        Ok(Room::Run(memory.frames.take_run(at, n)?))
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
