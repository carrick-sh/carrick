//! A CPU made of host threads, so that neutral crates run as ordinary tests.
//!
//! What belongs to a CPU is in the machine's record of that CPU. A host thread knows only which CPU it
//! has now, because `switch` hands the CPU to another one.
mod memory;
mod run;
pub use memory::*;
pub use run::*;

use carrick_arch::*;
use carrick_mem::{Memory, Sys};
use carrick_sync::{At, Clock, Current, Drain, DrainList, MaySleep, Platform, RawLock, SpinLock, Timers, Top};
use carrick_wire::{BootRecord, Count};
use std::{
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering::*},
};

pub struct Setup {
    pub cpus: u32,
    /// Whole blocks of 2 MiB. Only what is touched costs anything.
    pub ram: u64,
    /// What a CPU of [`Fake`] does at a drain point. [`own_errands`] will do without a kernel. With one
    /// it's `carrick_kernel::drain_here::<Fake>`.
    pub drain: fn(&mut At<'_, Drain>),
}
pub fn own_errands(at: &mut At<'_, Drain>) {
    // SAFETY: an errand gets a token that can't sleep.
    unsafe { Fake::drain_list(|list| list.run(at)) };
}

/// This process's machine. It lives as long as the process, so what it lends really is `'static`.
pub struct Machine {
    ram: carrick_machine::GuestRam,
    record: BootRecord,
    cpus: Vec<FakeCpuRecord>,
    memory: std::sync::OnceLock<Memory<Fake>>,
    setup: Setup,
}
struct FakeCpuRecord {
    head: CpuHead,
    list: DrainList,
    clock: Timers<Fake>,
    counts: [AtomicU64; Count::ALL],
}
// SAFETY: the list is only used by the host thread that has this CPU.
unsafe impl Sync for FakeCpuRecord {}

/// The machine for `carrick-mem` and streams. Every lock is a real one of its own, so a missing one
/// shows. Each CPU has one thread for its whole life: when that sleeps, the CPU is idle.
pub struct Fake;
impl Fake {
    /// Makes the machine, and runs `cpu` on every CPU at once. Returns when all of them have. Only once
    /// in a process: see [`alone`](crate::alone()).
    pub fn run(setup: Setup, cpu: impl Fn(CpuId, &mut At<'_, Top>, &Current<'_, Fake>) + Sync) -> &'static Machine {
        todo!()
    }
}
impl Machine {
    /// Over all CPUs.
    pub fn counts(&self) -> [u64; Count::ALL] {
        todo!()
    }
    pub fn ram(&self) -> &carrick_machine::GuestRam {
        &self.ram
    }
}
/// The CPU that the calling host thread has.
fn here() -> &'static FakeCpuRecord {
    todo!()
}
impl Sys for Fake {
    type A = FakeCpu;
    /// All RAM but the boot record's page, from the first call on.
    fn memory() -> &'static Memory<Fake> {
        todo!()
    }
    fn count(what: Count) {
        here().counts[what as usize].fetch_add(1, Relaxed);
    }
}
// SAFETY: each lock is a real spinlock. The other bodies answer for themselves when they come.
unsafe impl Platform for Fake {
    type U64 = AtomicU64;
    type Ptr<T> = AtomicPtr<T>;
    type Cell<T> = UnsafeCell<T>;
    type Lock = FakeLock;
    type Seat = FakeSeat;
    unsafe fn switch_away<H: MaySleep>(
        seat: &FakeSeat,
        at: &mut At<'_, H>,
        park: impl FnOnce() -> bool,
    ) {
        let drain = machine().setup.drain;
        drain(&mut at.lend());
        seat.cpu.store(FakeCpu::cpu().id.0, Relaxed);
        if park() {
            while !seat.queued.swap(false, Acquire) {
                FakeCpu::idle();
                FakeCpu::cpu().pending.swap(0, SeqCst);
                drain(&mut at.lend());
            }
        }
    }
    unsafe fn queue(seat: &FakeSeat, at: &mut At<'_, Drain>) {
        // Read first: once `queued` is set, the thread may be gone, and its seat with it.
        let cpu = CpuId(seat.cpu.load(Relaxed));
        seat.queued.store(true, Release);
        FakeCpu::wake(cpu)
    }
    fn nudge(seat: &FakeSeat) {
        FakeCpu::wake(CpuId(seat.cpu.load(Relaxed)))
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        f(&here().list)
    }
    fn clock() -> &'static Timers<Fake> {
        &here().clock
    }
    fn try_again(tries: u32) -> bool {
        std::thread::yield_now();
        tries < 100
    }
}
fn machine() -> &'static Machine {
    todo!()
}
/// One for each lock, so that a missing one shows.
pub struct FakeLock(SpinLock<Fake>);
impl RawLock for FakeLock {
    const ONE: bool = false;
    fn new() -> Self {
        FakeLock(SpinLock::new())
    }
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        // SAFETY: the caller's.
        unsafe { self.0.hold_with(|_| std::thread::yield_now(), f) }
    }
}
/// A thread of [`Fake`] never changes its CPU, so this is all there is to say. Every field is atomic,
/// because the thread may be gone while `queue` still has the reference.
#[derive(Default)]
pub struct FakeSeat {
    cpu: AtomicU32,
    queued: AtomicBool,
}
