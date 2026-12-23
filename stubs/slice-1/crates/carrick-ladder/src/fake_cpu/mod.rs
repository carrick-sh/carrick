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

/// This process's machine. It lives as long as the process, so what it lends really is `'static`.
pub struct Machine {
    ram: carrick_machine::GuestRam,
    record: BootRecord,
    cpus: Vec<FakeCpuRecord>,
    setup: Setup,
}
struct FakeCpuRecord {
    head: CpuHead,
}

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
    fn publish_entries() {}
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

/// [`OneEach`](crate::one_each::OneEach), on this CPU.
pub use crate::one_each::{OneEach as Fake, own_errands};
impl Fake {
    /// Makes the machine, and runs `cpu` on every CPU at once. Returns when all of them have. Only once
    /// in a process: see [`alone`](crate::alone()).
    pub fn run(setup: Setup, cpu: impl Fn(CpuId, &mut At<'_, Top>, &Current<'_, Fake>) + Sync) -> &'static Machine {
        todo!()
    }
}
impl Machine {
    pub fn ram(&self) -> &carrick_machine::GuestRam {
        &self.ram
    }
}
/// The CPU that the calling host thread has.
fn here() -> &'static FakeCpuRecord {
    todo!()
}
fn machine() -> &'static Machine {
    todo!()
}
