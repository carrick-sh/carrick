//! A CPU made of host threads, so that neutral crates run as ordinary tests.
//!
//! What belongs to a CPU is in the machine's record of that CPU. A host thread knows only which CPU it
//! has now, because `switch` hands the CPU to another one.
mod memory;
mod programs;
mod threads;
pub use memory::*;
pub use programs::*;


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

pub struct FakeCpu;
// SAFETY: `window` is a sum, `cpu` is this host thread's own, and a flush empties every CPU's cache.
unsafe impl Arch for FakeCpu {
    type Regs = FakeRegs;
    type Extra = ();
    type Pte = FakePte;
    type Root = FakeRoot;
    type Flush = FakeFlush;
    // 1.1c
    fn enter_user(regs: &mut FakeRegs) -> Trap {
        programs::run(regs)
    }
    fn save_extra(_: &mut ()) {}
    fn load_extra(_: &()) {}
    unsafe fn activate(root: &FakeRoot) {
        memory::activate(Some(root.0))
    }
    fn activate_kernel() {
        memory::activate(None)
    }
    fn flush(root: &FakeRoot, range: VaRange) -> FakeFlush {
        memory::flush(root, range)
    }
    fn publish_code(_: Frame) {}
    unsafe fn copy_user(to: *mut u8, from: *const u8, len: usize) -> usize {
        // SAFETY: the caller's.
        unsafe { memory::copy(to, from, len) }
    }
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
        memory::word(at, op)
    }
    // 1.1d
    unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
        // SAFETY: the caller's.
        unsafe { threads::switch(from, to) }
    }
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp {
        threads::prepare(s, entry, arg)
    }
    fn halt(code: HaltCode) -> ! {
        threads::halt(code)
    }
    // 1.1a: everything below
    const STACKS: usize = 1024;
    unsafe fn map_stack(place: usize, pages: [Frame; KernelStack::PAGES], table: Frame) -> (KernelStack, Option<Frame>) {
        todo!()
    }
    fn stack_at(place: usize) -> NonNull<u8> {
        todo!()
    }
    fn own_stack_use() -> StackUse {
        StackUse { deepest: 0, len: KernelStack::LEN }
    }
    unsafe fn new_root(table: Frame) -> FakeRoot {
        FakeRoot::new(table)
    }
    fn window(frame: Frame) -> NonNull<u8> {
        todo!()
    }
    fn cpu() -> &'static CpuHead {
        &here().head
    }
    fn now() -> Ticks {
        todo!()
    }
    fn alarm(at: Option<Ticks>) {
        todo!()
    }
    fn idle() {
        todo!()
    }
    fn wake(cpu: CpuId) {
        todo!()
    }
    fn doorbell() {
        todo!()
    }
}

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
