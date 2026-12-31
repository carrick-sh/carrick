//! Kernel stacks. Some stay when nobody has them, and are used again. The frames of the others go back.
use crate::{
    NoMemory, Sys, TakeError,
    frames::{Need, Run, gives_soon, may_run_out},
    free_list::FreeList,
};
use carrick_arch::{Arch, Flush, Frame, Gpa, KernelStack, PAGE, StackUse};
use carrick_sync::{At, Drain, HeapL, Law, Level, Locked, MayAllocate};
use carrick_wire::{Count, check, must, wrong};
use core::{array, ptr::NonNull, slice};

pub struct Stacks<S: Sys> {
    free: Locked<FreeStacks, HeapL, S>,
}
struct FreeStacks {
    /// Each is linked through its own last bytes, which every use writes anyway. So the link never
    /// hides how deep a stack was used.
    spare: FreeList,
    /// Bare: how many are on that list.
    spares: usize,
    places: Places,
    /// The deepest use of all that aren't mapped any more (STACK).
    ///
    /// Bare: a count of bytes.
    deepest: usize,
    /// The deepest use of all that there ever were, as [`check`](Stacks::check) saw it last.
    ///
    /// Bare: a count of bytes.
    measured: usize,
    /// How many somebody has.
    ///
    /// Bare: a count of stacks.
    out: usize,
}
/// Where the link is.
const LINK: usize = KernelStack::LEN - FreeList::LINK;
/// How much of a stack any thread may ever use (STACK).
const MOST: usize = 12 << 10;
/// So many stay when nobody has them.
const STAY: usize = 8;
/// So many go at once, because each time costs a flush on every CPU.
const AT_ONCE: usize = 8;

/// Where stacks are: a bit for each place. The lowest free one is taken first, so the page tables that stacks need stay
/// few.
struct Places {
    /// Bare: 64 places in each word.
    taken: &'static mut [u64],
    /// Every place in the words before this one is taken.
    ///
    /// Bare: a number of words.
    full: usize,
}
impl Places {
    /// Bare: the number of a place, for [`Arch::map_stack`].
    fn take(&mut self, all: usize) -> Option<usize> {
        let words = self.taken.iter_mut().enumerate().skip(self.full);
        for (n, word) in words {
            self.full = n;
            let place = n * 64 + word.trailing_ones() as usize;
            if place >= all {
                return None;
            }
            if *word != u64::MAX {
                *word |= *word + 1;
                return Some(place);
            }
        }
        None
    }
    /// Bare: the number of a place.
    fn give(&mut self, place: usize) {
        let word = must(self.taken.get_mut(place / 64), "no such place for a stack");
        let bit = 1 << (place % 64);
        check(*word & bit != 0, "STACK: this place had no stack");
        *word &= !bit;
        self.full = self.full.min(place / 64)
    }
    /// The first that has a stack, from this one on.
    ///
    /// Bare: the number of a place.
    fn next(&self, from: usize) -> Option<usize> {
        let mut rest = u64::MAX << (from % 64);
        for (n, word) in self.taken.iter().enumerate().skip(from / 64) {
            if word & rest != 0 {
                return Some(n * 64 + (word & rest).trailing_zeros() as usize);
            }
            rest = u64::MAX
        }
        None
    }
}
impl Law for FreeStacks {
    /// Nothing waits for a stack.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Stacks<S> {
    /// How many bytes [`new`](Stacks::new) wants: whole pages.
    pub(crate) const TABLE: usize = S::A::STACKS.div_ceil(8 * PAGE) * PAGE;
    /// # Safety
    /// The `TABLE` bytes from `table` on are frames of RAM that nobody else uses, ever, and they are zero.
    #[expect(
        clippy::disallowed_methods,
        reason = "a table of our own, not bytes that mean something"
    )]
    pub(crate) unsafe fn new(table: Gpa) -> Stacks<S> {
        let first = S::A::window(Frame(table.0 / PAGE as u64)).cast::<u64>();
        let places = Places {
            // SAFETY: the caller's. Zero is a word.
            taken: unsafe { slice::from_raw_parts_mut(first.as_ptr(), Self::TABLE / 8) },
            full: 0,
        };
        Stacks {
            free: Locked::new(FreeStacks {
                spare: FreeList::new(),
                spares: 0,
                places,
                deepest: 0,
                measured: 0,
                out: 0,
            }),
        }
    }
    /// How many somebody has.
    ///
    /// Bare: a count of stacks.
    pub fn out(&self, at: &mut At<'_, Drain>) -> usize {
        self.free.with(at, |free, _| free.out)
    }
    /// How deep any thread has ever gone, as [`Memory::check`](crate::Memory::check) saw it last. The measure can be too low by less than
    /// one frame, as in [`StackUse::leaves_a_quarter`].
    ///
    /// Bare: a count of bytes.
    pub fn deepest(&self, at: &mut At<'_, Drain>) -> usize {
        self.free.with(at, |free, _| free.measured)
    }
    /// What the check says of a thread that went too deep.
    pub const TOO_DEEP: &str = "STACK: a thread used more than 12 KiB of its stack";
    /// Each is spare or somebody has it, and no thread has ever used more than [`MOST`] of its stack. That goes
    /// for those in use too: nobody runs, and it only reads.
    ///
    /// # Safety
    /// Nobody makes a stack meanwhile, or gives one back.
    pub(crate) unsafe fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        let (mut made, mut from, mut deepest) = (0, 0, 0);
        while let Some(place) = self.free.with(at, |free, _| free.places.next(from)) {
            (made, from) = (made + 1, place + 1);
            if wrong!(NobodyMeasuresStacks) {
                continue;
            }
            let lowest = S::A::stack_at(place);
            // Only where nobody has been so far. So this doesn't read again and again what every thread uses.
            // SAFETY: `map` has filled it, because nobody is still at that, says the caller. So nobody unmaps it either.
            let more = unsafe { StackUse::of(lowest, KernelStack::LEN - deepest) };
            deepest += more.deepest
        }
        self.free.with(at, |free, _| {
            free.measured = deepest.max(free.deepest);
            if free.measured > MOST {
                return Err(Self::TOO_DEEP);
            }
            let spares = free.spare.walk(|_| Ok(()))?;
            if spares != free.spares || spares + free.out != made {
                return Err("STACK: a stack got lost");
            }
            if spares >= STAY + AT_ONCE {
                return Err("STACK: more stacks stay than should");
            }
            Ok(())
        })
    }
    /// One that was given back, or else a new one, filled with [`KernelStack::UNUSED`].
    pub fn take<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Result<KernelStack, TakeError> {
        may_run_out::<S>()?;
        let spare = self.free.with(at, |free, _| {
            let spare = free.spare.pop()?;
            free.spares -= 1;
            free.out += 1;
            Some(spare)
        });
        let stack = match spare {
            // SAFETY: `give` put it there, whole, and now it's ours.
            Some(link) => unsafe { KernelStack::new(link.sub(LINK)) },
            None => self.map(at)?,
        };
        if spare.is_none() || wrong!(ASpareStackIsFilledAgain) {
            fill(&stack)
        }
        S::count(Count::StackOut);
        Ok(stack)
    }
    fn map<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Result<KernelStack, TakeError> {
        let frames = &S::memory().frames;
        // All of it before the place is taken, so that only a stack has one.
        let pages: [Run<S>; KernelStack::PAGES] = [
            frames.take_run(at, 0, Need::CanDoWithout)?,
            frames.take_run(at, 0, Need::CanDoWithout)?,
            frames.take_run(at, 0, Need::CanDoWithout)?,
            frames.take_run(at, 0, Need::CanDoWithout)?,
        ];
        let table = frames.take_run(at, 0, Need::CanDoWithout)?;
        let place = self.free.with(at, |free, _| {
            let place = free.places.take(S::A::STACKS)?;
            free.out += 1;
            Some(place)
        });
        let Some(place) = place else {
            if wrong!(NoPlaceKeepsTheFrames) {
                pages.into_iter().for_each(|page| _ = page.into_first());
            }
            return Err(NoMemory.into());
        };
        let pages = pages.map(Run::into_first);
        // SAFETY: the place is ours. If it had a stack, `unmap` has flushed. The frames are new.
        let (stack, unused) = unsafe { S::A::map_stack(place, pages, table.into_first()) };
        if let Some(table) = unused {
            // SAFETY: `map_stack` had no use for it.
            drop(unsafe { Run::<S>::from_first(table) });
        }
        Ok(stack)
    }
    /// Its thread has left it for good.
    pub fn give(&self, at: &mut At<'_, Drain>, stack: KernelStack) {
        S::count(Count::StackBack);
        let too_many = self.free.with(at, |free, _| {
            let out = free.out.checked_sub(1);
            free.out = must(out, "STACK: more stacks came back than were out");
            if !wrong!(AStackThatCameBackIsLost) {
                // SAFETY: the whole stack is the caller's, who has just given it away.
                unsafe { free.spare.push(stack.lowest().add(LINK)) }
            }
            free.spares += 1;
            if free.spares < STAY + AT_ONCE || wrong!(EverySpareStackStays) {
                return None;
            }
            free.spares = STAY;
            Some(array::from_fn(|_| {
                let link = must(free.spare.pop(), "STACK: a stack got lost");
                // SAFETY: it was put there above, whole.
                unsafe { link.sub(LINK) }
            }))
        });
        if let Some(stacks) = too_many {
            self.unmap(at, stacks)
        }
    }
    /// These were spare, and nobody else can find them any more.
    fn unmap(&self, at: &mut At<'_, Drain>, stacks: [NonNull<u8>; AT_ONCE]) {
        // SAFETY: `take` has filled each, and it is still mapped.
        let depths = stacks.map(|lowest| unsafe { StackUse::of(lowest, KernelStack::LEN).deepest });
        let places = stacks.map(Self::place_of);
        gives_soon::<S>();
        // SAFETY: nobody uses them.
        let pages = places.map(|place| unsafe { S::A::unmap_stack(place) });
        let back = || {
            for page in pages.into_iter().flatten() {
                // SAFETY: `map` took each alone, and no CPU reaches it any more.
                drop(unsafe { Run::<S>::from_first(page) })
            }
        };
        let free_places =
            |free: &mut FreeStacks| places.iter().for_each(|&place| free.places.give(place));
        let too_early = wrong!(PlacesGoBeforeTheFlush);
        if too_early {
            self.free.with(at, |free, _| free_places(free))
        }
        S::count(Count::Flush);
        let flush = S::A::flush_stacks(&places);
        if wrong!(StacksGoBeforeTheFlush) {
            back();
            flush.wait()
        } else {
            flush.wait();
            back()
        }
        self.free.with(at, |free, _| {
            if !too_early {
                free_places(free)
            }
            if !wrong!(ADeepStackIsForgotten) {
                free.deepest = depths.into_iter().fold(free.deepest, usize::max)
            }
        })
    }
    /// Where [`Arch::stack_at`] says that it is. The places are all equally far from each other.
    ///
    /// Bare: the number of a place.
    fn place_of(lowest: NonNull<u8>) -> usize {
        let [first, second, this] =
            [S::A::stack_at(0), S::A::stack_at(1), lowest].map(|at| at.addr().get());
        (this - first) / (second - first)
    }
}
/// Uses this thread's stack down to one depth, whatever the call has used so far. `tests/stumble.rs` allows 10 KiB and the kernel 12, and only
/// the test should notice this one. It's a depth and no amount on top of the call's, because a call takes more on one CPU than on another: an
/// amount that is enough on x86-64 is too much on arm64. It goes on until it's there, so the lower limit is certain, and 1.5 KiB stay for the
/// last frame and an interrupt.
///
/// Apart, or its caller would need as much with nothing planted.
#[cfg(carrick_planted)]
#[inline(never)]
pub(crate) fn needs_much_stack<S: Sys>() {
    const DEPTH: usize = (10 << 10) + (1 << 9);
    let part = core::hint::black_box([0_u64; 8]);
    let here = NonNull::from(&part).cast::<u8>();
    // A CPU's own stack lies below all of the threads', and nobody measures it here.
    if here >= S::A::stack_at(0) {
        let lowest = S::A::stack_at(Stacks::<S>::place_of(here));
        let above = here.addr().get() - lowest.addr().get();
        if KernelStack::LEN - above < DEPTH {
            needs_much_stack::<S>()
        }
    }
    core::hint::black_box(&part);
}
/// Before its first use, so that it shows how deep any later one went.
fn fill(stack: &KernelStack) {
    // SAFETY: it is mapped and the caller's, and nothing runs on it yet.
    unsafe { StackUse::start(stack.lowest(), KernelStack::LEN) }
}
