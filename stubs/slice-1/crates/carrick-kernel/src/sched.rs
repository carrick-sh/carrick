//! Which thread runs, and what each CPU keeps for itself.
#![expect(clippy::disallowed_types, reason = "`ready` releases what CPU 0 built, and the others acquire it")]
use crate::{HostPort, Kinds, Owners, Process, Requests, Thread};
use carrick_arch::{Arch, CpuId, Frame, Gpa, PAGE, SavedSp};
use carrick_mem::{Memory, NoMemory, Pool, Ref, Space, Sys};
use carrick_sync::{
    At, Clock, Current, Drain, DrainList, Level, MaySleep, Platform, RawLock, SpinLock, Timers, Top,
};
use carrick_wire::{BootRecord, Count, MAX_CPUS, SlotTable, Ticks, TraceRing, index, must};
use core::{
    cell::{Cell, UnsafeCell},
    marker::PhantomData,
    mem::MaybeUninit,
    ptr::NonNull,
    sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering::*},
};

/// One machine's kernel. CPU 0 builds it, and it lives as long as the machine.
pub struct Kernel<S: Sys> {
    pub(crate) ground: Ground<S>,
    pub(crate) kinds: Kinds<S>,
    pub(crate) threads: Pool<Thread<S>>,
    pub(crate) processes: Pool<Process<S>>,
}
/// What there has to be before the first allocation. Making these needs no memory, and every CPU's
/// record points at them.
pub struct Ground<S: Sys> {
    pub memory: &'static Memory<S>,
    /// The one lock under every spinlock.
    pub lock: &'static SpinLock<S>,
    pub requests: &'static Requests<S>,
    /// The first CPU's. The others' follow it, one for each CPU.
    pub rings: NonNull<TraceRing>,
}
impl<S: Sys> Clone for Ground<S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: Sys> Copy for Ground<S> {}

/// Adds the kernel file's personalities, once there is memory for them.
pub type Add<A> = fn(&mut Kinds<Real<A>>, &mut At<'_, Top>) -> Result<(), NoMemory>;
/// What the first kernel thread does. It has no program.
pub type First<A> = fn(&mut At<'_, Top>, &Current<'_, Real<A>>, &'static Kernel<Real<A>>) -> !;

/// What the CPU leaf calls on every CPU at once.
pub fn run<A: Arch>(record: &'static BootRecord, cpu: CpuId, kinds: Add<A>) -> ! {
    run_with(record, cpu, kinds, crate::control::control::<A>)
}
/// The same with another first thread, for tests.
#[doc(hidden)]
pub fn run_with<A: Arch>(record: &'static BootRecord, cpu: CpuId, kinds: Add<A>, first: First<A>) -> ! {
    // SAFETY: this CPU has just started, and holds nothing.
    let mut at = unsafe { At::enter() };
    let place = |at: u64| A::window(Frame(at / PAGE as u64));
    let home = place(record.free_base).cast::<Home<A>>().as_ptr();
    // SAFETY: free memory is zero, and every CPU uses this word only as an atomic.
    let ready = unsafe { &(*home).ready };
    let mine = |ground| {
        // SAFETY: nobody else has this CPU's place, and it is there for ever.
        unsafe {
            let mine = NonNull::from(&mut *(&raw mut (*home).cpus[index(cpu.0.into())])).cast();
            ThisCpu::<Real<A>>::install(mine, A::now(), ground)
        }
    };
    if cpu != CpuId(0) {
        while ready.load(Acquire) == 0 {
            A::idle();
            A::cpu().pending.swap(0, SeqCst);
        }
        // SAFETY: CPU 0 wrote it before `ready`, and nobody changes it any more.
        mine(unsafe { *(*home).ground.assume_init_ref() });
        idle_for_ever(&mut at)
    }
    let after = (record.free_base + size_of::<Home<A>>() as u64).next_multiple_of(PAGE as u64);
    // SAFETY: only CPU 0 is here, and it writes each part before it lends it, for ever.
    unsafe {
        let memory = Memory::new(Gpa(after)..Gpa(record.ram_base + record.ram_len));
        let memory: &'static Memory<Real<A>> = (*home).memory.write(memory);
        let lock: &'static SpinLock<Real<A>> = (*home).lock.write(SpinLock::new());
        let table = place(record.slots).cast::<SlotTable>().as_ref();
        let requests: &'static Requests<_> = (*home).requests.write(Requests::new(table, &(*home).owners));
        let ground = Ground { memory, lock, requests, rings: place(record.trace).cast() };
        (*home).ground.write(ground);
        mine(ground);
        // From here on this CPU can allocate.
        let mut all = Kinds::new();
        must(kinds(&mut all, &mut at).ok(), "no memory for the personalities");
        let kernel: &'static Kernel<Real<A>> = (*home).kernel.write(Kernel {
            ground,
            kinds: all,
            threads: Pool::new::<Real<A>>(),
            processes: Pool::new::<Real<A>>(),
        });
        start_first(&mut at, kernel, first);
    }
    ready.store(1, Release);
    for other in 1..record.cpus {
        A::wake(CpuId(other))
    }
    idle_for_ever(&mut at)
}
fn start_first<A: Arch>(at: &mut At<'_, Top>, kernel: &'static Kernel<Real<A>>, first: First<A>) {
    todo!()
}
fn idle_for_ever(at: &mut At<'_, Top>) -> ! {
    todo!()
}

/// The kernel's own place, at the start of free memory, which is zero. Every CPU computes the same
/// address, and no writable static is needed.
#[repr(C)]
struct Home<A: Arch> {
    /// 0 until CPU 0 has built the rest.
    ready: AtomicU32,
    memory: MaybeUninit<Memory<Real<A>>>,
    lock: MaybeUninit<SpinLock<Real<A>>>,
    requests: MaybeUninit<Requests<Real<A>>>,
    ground: MaybeUninit<Ground<Real<A>>>,
    kernel: MaybeUninit<Kernel<Real<A>>>,
    cpus: [MaybeUninit<ThisCpu<Real<A>>>; MAX_CPUS],
    owners: Owners,
}

/// What this CPU keeps, and no other CPU touches.
pub struct ThisCpu<S: Sys> {
    ground: Ground<S>,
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
        // SAFETY: `install` put this CPU's record there, for ever. The token keeps us on this CPU.
        let cpu = unsafe { S::A::cpu().kernel().cast::<ThisCpu<S>>().as_ref() };
        (must(cpu, "this CPU has no record yet"), at.lend())
    }
    /// Makes this CPU's record at `place`, and tells the CPU where it is.
    ///
    /// # Safety
    /// Once on each CPU, before anything here asks for it. `place` is unused memory, for ever, and
    /// belongs to this CPU.
    pub unsafe fn install(place: NonNull<ThisCpu<S>>, now: Ticks, ground: Ground<S>) {
        let head = S::A::cpu();
        let new = ThisCpu {
            ground,
            host: HostPort::new(ground.requests, head.id),
            timers: Timers::new(Clock::new(now)),
            drain_list: DrainList::new(),
            space: Cell::new(None),
        };
        // SAFETY: the caller's.
        unsafe {
            place.write(new);
            head.set_kernel(place.as_ptr().cast())
        }
    }
}

/// The same on every CPU, so it doesn't matter if the thread moves meanwhile.
fn ground<S: Sys>() -> Ground<S> {
    // SAFETY: `install` put it there, for ever.
    let cpu = unsafe { S::A::cpu().kernel().cast::<ThisCpu<S>>().as_ref() };
    must(cpu, "this CPU has no record yet").ground
}

/// This CPU's. If the thread moves meanwhile, another CPU's count or entry goes in here too, and every sum is right.
pub(crate) fn ring<S: Sys>() -> &'static TraceRing {
    let (ground, cpu) = (ground::<S>(), S::A::cpu().id);
    // SAFETY: the loader made one for each CPU, they stay there for ever, and all of it is atomic.
    unsafe { ground.rings.add(index(cpu.0.into())).as_ref() }
}

/// The real machine: CPU `A`, its atomics, and this crate's scheduler.
pub struct Real<A: Arch>(PhantomData<fn() -> A>);
impl<A: Arch> Sys for Real<A> {
    type A = A;
    /// [`Kernel`]'s, found through this CPU.
    fn memory() -> &'static Memory<Self> {
        ground::<Self>().memory
    }
    fn count(what: Count) {
        // Relaxed: nobody reads it before the machine has halted, or the thread itself does.
        ring::<Self>().counts[what as usize].fetch_add(1, Relaxed);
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
    unsafe fn queue(seat: &Seat, at: &mut At<'_, Drain>) {
        todo!()
    }
    fn nudge(seat: &Seat) {
        todo!()
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        // SAFETY: as above. `f` doesn't sleep, so we stay on this CPU until it returns.
        let cpu = unsafe { A::cpu().kernel().cast::<ThisCpu<Self>>().as_ref() };
        f(&must(cpu, "this CPU has no record yet").drain_list)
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
        // SAFETY: the caller's.
        unsafe { ground::<Real<A>>().lock.hold_with(|_| core::hint::spin_loop(), f) }
    }
}
