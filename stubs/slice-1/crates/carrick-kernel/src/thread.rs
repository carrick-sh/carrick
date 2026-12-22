//! Threads, and what kernel code running on one can reach.
use crate::{Kernel, Process, ThreadRole};
use carrick_arch::{Arch, KernelStack};
use carrick_mem::{Pooled, Ref, Space, Sys, UserRange};
use carrick_sync::{Alert, At, Current, Drain, Killed, Level, Top, Word};
use carrick_wire::{End, Racy};
use core::{marker::PhantomData, ops::Deref};

/// The core's own number for a thread. A program never sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadId(pub u64);

pub struct Thread<S: Sys> {
    id: ThreadId,
    word: Word<S>,
    /// The control thread has none. A [`Cx`] borrows it, so only a thread with a program has one.
    program: Option<Program<S>>,
    /// Gone once it has been given back.
    stack: Option<KernelStack>,
}
struct Program<S: Sys> {
    process: Ref<Process<S>>,
    role: Ref<dyn ThreadRole<S>>,
}
impl<S: Sys> Pooled for Thread<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if let Some(stack) = self.stack.take() {
            S::memory().stacks.give(at, stack)
        }
    }
}
impl<S: Sys> Thread<S> {
    pub fn id(&self) -> ThreadId {
        self.id
    }
    /// Only the thread's own personality posts, because only it knows what the bits mean.
    pub fn post<H: Level>(&self, at: &mut At<'_, H>, bit: Alert) {
        self.word.post(at, bit)
    }
}

/// The address space that the running thread is in, and the thread's one count on it. The count lasts
/// as long as the thread, or until [`Process::commit_space`] changes it. If each call took a count,
/// all threads of a process would fight over one number.
pub struct ActiveSpace<S: Sys> {
    space: Ref<Space<S>>,
    here: PhantomData<*mut ()>,
}
impl<S: Sys> Deref for ActiveSpace<S> {
    type Target = Space<S>;
    fn deref(&self) -> &Space<S> {
        &self.space
    }
}

/// A thread in the kernel, on behalf of its program. The token, the thread and its space are fields,
/// so that one call can borrow all three: `out.write(&mut cx.at, &cx.me, &mut from, ..)`, where
/// `from` is a copy out of `cx.space`.
pub struct Cx<'a, S: Sys> {
    pub at: At<'a, Top>,
    pub me: Current<'a, S>,
    pub space: ActiveSpace<S>,
    program: &'a Program<S>,
    kernel: &'static Kernel<S>,
    regs: &'a mut <S::A as Arch>::Regs,
}
impl<'a, S: Sys> Cx<'a, S> {
    pub fn kernel(&self) -> &'static Kernel<S> {
        self.kernel
    }
    pub fn process(&self) -> &'a Ref<Process<S>> {
        &self.program.process
    }
    pub fn regs(&mut self) -> &mut <S::A as Arch>::Regs {
        self.regs
    }
    /// Only a process sets its own code. The thread ends when it next leaves the kernel.
    pub fn end_process(&mut self, end: End) {
        todo!()
    }
    /// For long loops. A drain point, and lets another thread run if one should.
    pub fn breathe(&mut self) -> Result<(), Killed> {
        todo!()
    }
}

/// A thread on its way out. It has already obeyed its kill, so nothing here can be cut short, and
/// nothing can wait for what may never come.
pub struct Exiting<'a, S: Sys> {
    at: At<'a, Top>,
    me: Current<'a, S>,
    thread: &'a Thread<S>,
}
impl<S: Sys> Exiting<'_, S> {
    /// Good for any spinlock.
    pub fn at(&mut self) -> At<'_, Drain> {
        self.at.lend()
    }
    /// Uses a reserve of frames that nothing else can. Returns how many bytes were *not* written.
    pub fn put(&mut self, to: UserRange, from: &Racy<'_>) -> usize {
        todo!()
    }
}
