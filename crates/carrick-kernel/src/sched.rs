//! Which thread runs, and what each CPU keeps for itself.
use crate::{HostPort, Kinds};
use carrick_arch::{Arch, CpuId, SavedSp};
use carrick_mem::{Memory, NoMemory, Ref, Space, Sys};
use carrick_sync::{
    At, Drain, DrainList, Level, MaySleep, Platform, RawLock, SpinLock, Timers, Top,
};
use carrick_wire::{BootRecord, Count};
use core::{
    cell::{Cell, UnsafeCell},
    marker::PhantomData,
    sync::atomic::{AtomicPtr, AtomicU64},
};

/// One machine's kernel. CPU 0 builds it, and it lives as long as the machine.
pub struct Kernel<S: Sys> {
    memory: Memory<S>,
    lock: SpinLock<S>,
    kinds: Kinds<S>,
}

/// What the CPU leaf calls on every CPU at once. `kinds` adds the kernel file's personalities, once
/// there is memory for them.
pub fn run<S: Sys>(
    record: &'static BootRecord,
    cpu: CpuId,
    kinds: fn(&mut Kinds<S>, &mut At<'_, Top>) -> Result<(), NoMemory>,
) -> ! {
    todo!()
}

/// What this CPU keeps, and no other CPU touches.
pub struct ThisCpu<S: Sys> {
    pub host: HostPort<S>,
    /// For the threads that went to sleep here, and the objects that enrolled here.
    timers: Timers<S>,
    drain_list: DrainList,
    /// The space that is active here. So a space outlives every CPU that is on it.
    space: Cell<Option<Ref<Space<S>>>>,
}
impl<S: Sys> ThisCpu<S> {
    /// The thread can't move to another CPU while it has this, because the token that comes with
    /// it can't sleep.
    pub fn here<'x, H: Level>(at: &'x mut At<'_, H>) -> (&'x ThisCpu<S>, At<'x, Drain>) {
        let at = at.lend::<Drain>();
        todo!()
    }
}

/// The real machine: CPU `A`, its atomics, and this crate's scheduler.
pub struct Real<A: Arch>(PhantomData<fn() -> A>);
impl<A: Arch> Sys for Real<A> {
    type A = A;
    /// [`Kernel`]'s, found through this CPU.
    fn memory() -> &'static Memory<Self> {
        todo!()
    }
    fn count(what: Count) {
        todo!()
    }
}
// SAFETY: 1.2 writes the bodies, and answers for them.
unsafe impl<A: Arch> Platform for Real<A> {
    type U64 = AtomicU64;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock = KernelLock<A>;
    type Seat = Seat;
    unsafe fn switch_away<H: MaySleep>(
        seat: &Seat,
        at: &mut At<'_, H>,
        park: impl FnOnce() -> bool,
    ) {
        todo!()
    }
    unsafe fn queue(seat: *const Seat, at: &mut At<'_, Drain>) {
        todo!()
    }
    fn nudge(seat: &Seat) {
        todo!()
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        todo!()
    }
    fn clock() -> &'static Timers<Self> {
        todo!()
    }
    fn try_again(tries: u32) -> bool {
        todo!()
    }
}

/// Where a thread's stack was left, and where it may run.
pub struct Seat {
    saved: UnsafeCell<SavedSp>,
}
// SAFETY: `saved` belongs to the CPU that is switching the thread, one at a time.
unsafe impl Sync for Seat {}

/// The one lock under every spinlock: `Kernel::lock`, found through this CPU.
pub struct KernelLock<A: Arch>(PhantomData<fn() -> A>);
impl<A: Arch> RawLock for KernelLock<A> {
    const ONE: bool = true;
    fn new() -> Self {
        KernelLock(PhantomData)
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        todo!()
    }
}
