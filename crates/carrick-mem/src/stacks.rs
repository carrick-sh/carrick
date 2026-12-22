//! Kernel stacks. They are mapped once, and then used again and again.
use crate::{NoMemory, Sys};
use carrick_arch::{Arch, KernelStack};
use carrick_sync::{At, Drain, HeapL, Law, Level, Locked, MaySleep};
use carrick_wire::Racy;
use core::ptr::NonNull;

pub struct Stacks<S: Sys> {
    free: Locked<FreeStacks, HeapL, S>,
}
struct FreeStacks {
    /// Each is linked through its own last bytes, which every use writes anyway. So the link never
    /// hides how deep a stack was used.
    first: Option<NonNull<u8>>,
    spare: usize,
    /// The next place that [`Arch::map_stack`] was never asked for. Every place below it is a stack.
    next: usize,
}
// SAFETY: a spare stack belongs to nobody else, and the lock has the list.
unsafe impl Send for FreeStacks {}
impl Law for FreeStacks {
    /// Nothing waits for a stack.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Stacks<S> {
    /// 12 of 16 KiB (STACK).
    pub const MOST: usize = KernelStack::LEN / 4 * 3;
    pub(crate) fn new() -> Stacks<S> {
        Stacks {
            free: Locked::new(FreeStacks { first: None, spare: 0, next: 0 }),
        }
    }
    /// One that was given back, or else a new one, filled with [`KernelStack::UNUSED`].
    pub fn take<H: MaySleep>(&self, at: &mut At<'_, H>) -> Result<KernelStack, NoMemory> {
        todo!()
    }
    /// Its thread has left it for good.
    pub fn give(&self, at: &mut At<'_, Drain>, stack: KernelStack) {
        self.free.with(at, |free, _| todo!())
    }
    /// How far the fullest stack was ever used, in bytes. Every CPU is idle, so no stack changes.
    pub(crate) fn deepest(&self, at: &mut At<'_, Drain>) -> usize {
        let made = self.free.with(at, |free, _| free.next);
        let used = |place| {
            // SAFETY: `map_stack` mapped it, for ever, and everything that reads it here is atomic.
            let all = unsafe { Racy::new(S::A::stack_at(place), KernelStack::LEN) };
            let words = (0..KernelStack::LEN).step_by(8);
            let unused = words.take_while(|&i| {
                all.read(i) == Some(KernelStack::UNUSED)
            });
            KernelStack::LEN - 8 * unused.count()
        };
        (0..made).map(used).max().unwrap_or(0)
    }
    pub(crate) fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        match self.deepest(at) <= Self::MOST {
            true => Ok(()),
            false => Err("STACK: a kernel stack was used past 12 of its 16 KiB"),
        }
    }
}
