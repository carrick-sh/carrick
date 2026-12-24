//! Kernel stacks. They are mapped once, and then used again and again.
use crate::{
    NoMemory, Sys,
    frames::{Run, may_run_out},
    free_list::FreeList,
};
use carrick_arch::{Arch, KernelStack, StackUse};
use carrick_sync::{At, Drain, HeapL, Law, Level, Locked, MaySleep};
use carrick_wire::{Count, must, wrong};

pub struct Stacks<S: Sys> {
    free: Locked<FreeStacks, HeapL, S>,
}
struct FreeStacks {
    /// Each is linked through its own last bytes, which every use writes anyway. So the link never
    /// hides how deep a stack was used.
    spare: FreeList,
    /// The next place that [`Arch::map_stack`] was never asked for.
    ///
    /// Bare: how many places were ever used.
    next: usize,
    /// How many somebody has.
    ///
    /// Bare: a count of stacks.
    out: usize,
}
/// Where the link is.
const LINK: usize = KernelStack::LEN - FreeList::LINK;
/// How much of a stack any thread may ever use (STACK).
const MOST: usize = 12 << 10;
impl Law for FreeStacks {
    /// Nothing waits for a stack.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Stacks<S> {
    pub(crate) fn new() -> Stacks<S> {
        Stacks {
            free: Locked::new(FreeStacks {
                spare: FreeList::new(),
                next: 0,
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
    /// Each is spare or somebody has it, and no thread has ever used more than [`MOST`] of its stack. That goes
    /// for those in use too: what it reads is far below where a thread may be.
    ///
    /// # Safety
    /// Nobody is making a stack meanwhile.
    pub(crate) unsafe fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        let (made, out, spare) = self.free.with(at, |free, _| {
            (free.next, free.out, free.spare.walk(|_| Ok(())))
        });
        if spare? + out != made {
            return Err("STACK: a stack got lost");
        }
        if wrong!(NobodyMeasuresStacks) {
            return Ok(());
        }
        for place in 0..made {
            let lowest = S::A::stack_at(place);
            let unused = (0..KernelStack::LEN - MOST).step_by(8).all(|i| {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "it looks for what a thread wrote"
                )]
                // SAFETY: `map` has filled it, because nobody is still at that, says the caller. It stays
                // mapped, and no thread should be this deep.
                let word = unsafe { lowest.add(i).cast::<u64>().read_volatile() };
                word == KernelStack::UNUSED
            });
            if !unused {
                return Err("STACK: a thread used more than 12 KiB of its stack");
            }
        }
        Ok(())
    }
    /// One that was given back, or else a new one, filled with [`KernelStack::UNUSED`].
    pub fn take<H: MaySleep>(&self, at: &mut At<'_, H>) -> Result<KernelStack, NoMemory> {
        may_run_out::<S>()?;
        let spare = self.free.with(at, |free, _| {
            let spare = free.spare.pop()?;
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
    fn map<H: MaySleep>(&self, at: &mut At<'_, H>) -> Result<KernelStack, NoMemory> {
        let frames = &S::memory().frames;
        // All of it before the place is taken, because a place can't be given back.
        let pages: [Run<S>; KernelStack::PAGES] = [
            frames.take_run(at, 0)?,
            frames.take_run(at, 0)?,
            frames.take_run(at, 0)?,
            frames.take_run(at, 0)?,
        ];
        let table = frames.take_run(at, 0)?;
        let place = self.free.with(at, |free, _| {
            let place = free.next;
            (place < S::A::STACKS).then(|| {
                free.next += 1;
                free.out += 1;
                place
            })
        });
        let Some(place) = place else {
            if wrong!(NoPlaceKeepsTheFrames) {
                pages.into_iter().for_each(|page| _ = page.into_first());
            }
            return Err(NoMemory);
        };
        let pages = pages.map(Run::into_first);
        // SAFETY: the place was never used, and the frames are new and never come back.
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
        self.free.with(at, |free, _| {
            let out = free.out.checked_sub(1);
            free.out = must(out, "STACK: more stacks came back than were out");
            if !wrong!(AStackThatCameBackIsLost) {
                // SAFETY: the whole stack is the caller's, who has just given it away.
                unsafe { free.spare.push(stack.lowest().add(LINK)) }
            }
        })
    }
}
/// Before its first use, so that it shows how deep any later one went.
fn fill(stack: &KernelStack) {
    // SAFETY: it is mapped and the caller's, and nothing runs on it yet.
    unsafe { StackUse::start(stack.lowest(), KernelStack::LEN) }
}
