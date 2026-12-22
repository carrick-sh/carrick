//! Kernel stacks. They are mapped once, and then used again and again.
use crate::{NoMemory, Sys};
use carrick_arch::KernelStack;
use carrick_sync::{At, Drain, HeapL, Law, Level, Locked, MaySleep};
use core::marker::PhantomData;

pub struct Stacks<S: Sys> {
    free: Locked<FreeStacks, HeapL, S>,
}
struct FreeStacks {
    /// Each is linked through its own memory.
    stacks: PhantomData<KernelStack>,
    /// The next place that [`Arch::map_stack`](carrick_arch::Arch::map_stack) was never asked for.
    next: usize,
}
impl Law for FreeStacks {
    /// Nothing waits for a stack.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Stacks<S> {
    /// One that was given back, or else a new one.
    pub fn take<H: MaySleep>(&self, at: &mut At<'_, H>) -> Result<KernelStack, NoMemory> {
        todo!()
    }
    /// Its thread has left it for good.
    pub fn give(&self, at: &mut At<'_, Drain>, stack: KernelStack) {
        self.free.with(at, |free, _| todo!())
    }
}
