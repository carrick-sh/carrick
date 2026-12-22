//! A machine with no scheduler: each CPU has one thread for its whole life, and when that sleeps, the CPU is
//! idle. Every gate has a real lock of its own, so a missing one shows. `carrick-mem` and streams are tested
//! on it, on a real CPU in a kernel file and on [`FakeCpu`](crate::fake_cpu::FakeCpu) in a hosted test.
#[cfg(not(target_os = "none"))]
pub use crate::fake_cpu::FakeCpu as Cpu;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub use carrick_cpu_arm64::Arm64 as Cpu;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub use carrick_cpu_x86::X86 as Cpu;
use carrick_arch::{Arch, CpuId, Gpa};
use carrick_mem::{Memory, Sys};
use carrick_sync::{At, Clock, Drain, DrainList, MaySleep, Platform, RawLock, SpinLock, Timers, Top};
use carrick_wire::{Count, MAX_CPUS, index};
use core::{
    cell::UnsafeCell,
    mem::MaybeUninit,
    ops::Range,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering::*},
};

pub struct OneEach;
/// What a CPU does at a drain point. [`own_errands`] will do without a kernel. With one it's
/// `carrick_kernel::drain_here::<OneEach>`.
pub type Errands = fn(&mut At<'_, Drain>);

struct OneCpu {
    list: DrainList,
    clock: UnsafeCell<MaybeUninit<Timers<OneEach>>>,
    counts: [AtomicU64; Count::ALL],
}
/// This machine. There is one in a guest, and one in a process: see `alone`.
struct All {
    ready: AtomicBool,
    memory: UnsafeCell<MaybeUninit<Memory<OneEach>>>,
    drain: UnsafeCell<Errands>,
    cpus: [OneCpu; MAX_CPUS],
}
// SAFETY: CPU 0 writes `memory` and `drain` before `ready`. Each CPU's list and clock are its own.
unsafe impl Sync for All {}
static ALL: All = All {
    ready: AtomicBool::new(false),
    memory: UnsafeCell::new(MaybeUninit::uninit()),
    drain: UnsafeCell::new(own_errands),
    cpus: [const {
        OneCpu {
            list: DrainList::new(),
            clock: UnsafeCell::new(MaybeUninit::uninit()),
            counts: [const { AtomicU64::new(0) }; Count::ALL],
        }
    }; MAX_CPUS],
};
fn here() -> &'static OneCpu {
    &ALL.cpus[index(Cpu::cpu().id.0.into())]
}
impl OneEach {
    /// CPU 0 makes the memory. The others wait until it's there.
    ///
    /// # Safety
    /// Every CPU calls it once, before anything else, and holds nothing. `free` is as `Memory::new` wants it.
    pub unsafe fn enter<'x>(cpu: CpuId, free: Range<Gpa>, drain: Errands) -> At<'x, Top> {
        // SAFETY: the clock is this CPU's, and CPU 0 is alone until `ready`.
        unsafe {
            (*here().clock.get()).write(Timers::new(Clock::new(Cpu::now())));
            if cpu == CpuId(0) {
                *ALL.drain.get() = drain;
                (*ALL.memory.get()).write(Memory::new(free));
                ALL.ready.store(true, Release);
            }
            while !ALL.ready.load(Acquire) {
                relax(0)
            }
            At::enter()
        }
    }
    /// Over all CPUs. Exact once they have finished.
    pub fn counts() -> [u64; Count::ALL] {
        core::array::from_fn(|what| ALL.cpus.iter().map(|cpu| cpu.counts[what].load(Relaxed)).sum())
    }
}
pub fn own_errands(at: &mut At<'_, Drain>) {
    // SAFETY: an errand gets a token that can't sleep.
    unsafe { OneEach::drain_list(|list| list.run(at)) };
}
fn errands(at: &mut At<'_, Drain>) {
    // SAFETY: nobody writes it after `ready`.
    unsafe { (*ALL.drain.get())(at) }
}
fn relax(_: u32) {
    #[cfg(target_os = "none")]
    core::hint::spin_loop();
    #[cfg(not(target_os = "none"))]
    std::thread::yield_now();
}

impl Sys for OneEach {
    type A = Cpu;
    fn memory() -> &'static Memory<OneEach> {
        // SAFETY: `enter` returned, so it's there for ever.
        unsafe { (*ALL.memory.get()).assume_init_ref() }
    }
    fn count(what: Count) {
        here().counts[what as usize].fetch_add(1, Relaxed);
    }
}
// SAFETY: each lock is a real spinlock, and a thread never leaves its CPU.
unsafe impl Platform for OneEach {
    type U64 = AtomicU64;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock = OwnLock;
    type Seat = OwnSeat;
    unsafe fn switch_away<H: MaySleep>(seat: &OwnSeat, at: &mut At<'_, H>, park: impl FnOnce() -> bool) {
        errands(&mut at.lend());
        seat.cpu.store(Cpu::cpu().id.0, Relaxed);
        if park() {
            while !seat.queued.swap(false, Acquire) {
                Cpu::idle();
                Cpu::cpu().pending.swap(0, SeqCst);
                errands(&mut at.lend());
            }
        }
    }
    unsafe fn queue(seat: &OwnSeat, _: &mut At<'_, Drain>) {
        // Read first: once `queued` is set, the thread may be gone, and its seat with it.
        let cpu = CpuId(seat.cpu.load(Relaxed));
        seat.queued.store(true, Release);
        Cpu::wake(cpu)
    }
    fn nudge(seat: &OwnSeat) {
        Cpu::wake(CpuId(seat.cpu.load(Relaxed)))
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        f(&here().list)
    }
    fn clock() -> &'static Timers<OneEach> {
        // SAFETY: `enter` made it.
        unsafe { (*here().clock.get()).assume_init_ref() }
    }
    fn try_again(tries: u32) -> bool {
        relax(tries);
        tries < 100
    }
}
pub struct OwnLock(SpinLock<OneEach>);
impl RawLock for OwnLock {
    const ONE: bool = false;
    fn new() -> Self {
        OwnLock(SpinLock::new())
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        // SAFETY: the caller's.
        unsafe { self.0.hold_with(relax, f) }
    }
}
/// Every field is atomic, because the thread may be gone while `queue` still has the reference.
#[derive(Default)]
pub struct OwnSeat {
    cpu: AtomicU32,
    queued: AtomicBool,
}
