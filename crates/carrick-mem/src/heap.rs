//! Memory for whatever is smaller than a page, by size. Everything that allocates takes from here or
//! from the frames, so one place can check it all.
use crate::{
    Frames, NoMemory, Sys,
    frames::{Run, may_run_out},
    free_list::{FreeList, check_poison, poison},
};
use carrick_arch::{Arch, PAGE};
use carrick_sync::{At, Drain, Errand, HeapL, Law, Level, Locked, MaySleep};
use carrick_wire::{Count, check, must, wrong};
use core::{
    alloc::Layout, array, cell::Cell, marker::PhantomData, mem::ManuallyDrop, ptr::NonNull,
};

const SMALLEST: usize = 64;
/// 64, 128 and so on up to 4,096 bytes.
const SIZES: usize = 7;

/// Pages, each cut into pieces of one size. A page stays here for as long as the machine runs.
pub(crate) struct Heap<S: Sys> {
    spare: [Locked<Spare, HeapL, S>; SIZES],
}
struct Spare {
    pieces: FreeList,
    /// How many pages were cut.
    ///
    /// Bare: a count of pages.
    pages: usize,
    /// How many of their pieces somebody has.
    ///
    /// Bare: a count of pieces.
    out: usize,
}
impl Law for Spare {
    /// Nothing waits for memory here.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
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
                    out: 0,
                })
            }),
        }
    }
    /// Of each size, as many are out or spare as were ever made.
    pub(crate) fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        for (size, spare) in self.spare.iter().enumerate() {
            let each = PAGE / (SMALLEST << size);
            let (all, made) = spare.with(at, |spare, _| {
                let n = spare.pieces.walk(|_| Ok(()));
                (n.map(|n| n + spare.out), spare.pages * each)
            });
            if all? != made {
                return Err("PAGE: a piece of the heap got lost");
            }
        }
        Ok(())
    }
    /// It holds anything, because whoever had it last didn't clean up.
    pub(crate) fn take<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        from: &Frames<S>,
        size: Size,
    ) -> Result<Piece<S>, NoMemory> {
        if !wrong!(APieceComesUnasked) {
            may_run_out::<S>()?
        }
        let spare = self.spare(size).with(at, |spare, _| {
            let piece = spare.pieces.pop()?;
            spare.out += 1;
            Some(piece)
        });
        let piece = match spare {
            Some(piece) => piece,
            None => self.cut(at, from, size)?,
        };
        // SAFETY: it was spare, and now it's ours.
        unsafe { check_poison(piece, size.bytes()) };
        S::count(Count::PieceOut);
        Ok(Piece {
            at: piece,
            size,
            from: PhantomData,
        })
    }
    /// A new page. One piece is for the caller, and the others are spare.
    fn cut<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        from: &Frames<S>,
        size: Size,
    ) -> Result<NonNull<u8>, NoMemory> {
        let page = S::A::window(from.take_run(at, 0)?.into_first());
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
            for i in (size.bytes()..end).step_by(size.bytes()) {
                // SAFETY: as above.
                unsafe { spare.pieces.push(page.add(i)) }
            }
        });
        Ok(page)
    }
    /// # Safety
    /// `piece` came from `take` with the same size, and nobody uses it any more.
    pub(crate) unsafe fn give(&self, at: &mut At<'_, Drain>, piece: NonNull<u8>, size: Size) {
        // SAFETY: the caller's.
        unsafe { poison(piece, size.bytes()) };
        S::count(Count::PieceBack);
        self.spare(size).with(at, |spare, _| {
            // SAFETY: the caller's.
            unsafe { spare.pieces.push(piece) }
            let out = spare.out.checked_sub(1);
            spare.out = must(out, "PAGE: a piece came back that wasn't out")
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
            S::drain_list(|list| list.push(dead.cast()))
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
    pub(crate) fn new<H: MaySleep>(at: &mut At<'_, H>, what: Layout) -> Result<Self, NoMemory> {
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
