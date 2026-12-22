//! Threads, and what kernel code running on one can reach.
use crate::{Kernel, Process, ThreadRole};
use carrick_arch::Arch;
use carrick_mem::{Ref, Space, Sys, UserRange};
use carrick_sync::{Alert, At, Current, Drain, Killed, Level, Top, Word};
use carrick_wire::{End, Racy};

/// The core's own number for a thread. A program never sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadId(pub u64);

pub struct Thread<S: Sys> {
    id: ThreadId,
    word: Word<S>,
    process: Ref<Process<S>>,
    role: Ref<dyn ThreadRole<S>>,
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

/// A thread in the kernel, on behalf of its program. The token and the thread are fields, so that
/// one call can borrow both: `gate.wait(&mut cx.at, &cx.me, ..)`.
pub struct Cx<'a, S: Sys> {
    pub at: At<'a, Top>,
    pub me: Current<'a, S>,
    thread: &'a Thread<S>,
    kernel: &'static Kernel<S>,
    regs: &'a mut <S::A as Arch>::Regs,
}
impl<S: Sys> Cx<'_, S> {
    pub fn kernel(&self) -> &'static Kernel<S> {
        self.kernel
    }
    pub fn process(&self) -> &Ref<Process<S>> {
        &self.thread.process
    }
    /// Counted, not borrowed: `exec` may replace the space while the caller still has this one.
    pub fn space(&mut self) -> Ref<Space<S>> {
        let process = &self.thread.process;
        process.current_space(&mut self.at)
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
