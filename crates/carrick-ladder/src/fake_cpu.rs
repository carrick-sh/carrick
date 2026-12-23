//! A CPU made of host threads, so that neutral crates run as ordinary tests.
use carrick_arch::*;
use carrick_mem::{Memory, Sys};
use carrick_sync::{At, Drain, DrainList, MaySleep, Platform, RawLock, SpinLock, Timers};
use carrick_wire::Count;
use std::{
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{AtomicPtr, AtomicU64},
};

/// The machine that hosted tests run on.
pub struct Fake;
impl Sys for Fake {
    type A = FakeCpu;
    fn memory() -> &'static Memory<Fake> {
        todo!()
    }
    fn count(what: Count) {
        todo!()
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
        todo!()
    }
    unsafe fn queue(seat: *const FakeSeat, at: &mut At<'_, Drain>) {
        todo!()
    }
    fn nudge(seat: &FakeSeat) {
        todo!()
    }
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
        std::thread_local!(static LIST: DrainList = const { DrainList::new() });
        LIST.with(f)
    }
    fn clock() -> &'static Timers<Fake> {
        todo!()
    }
    fn earlier(clock: &Timers<Fake>) {
        todo!()
    }
    fn try_again(tries: u32) -> bool {
        todo!()
    }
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
/// The host thread behind a kernel thread.
pub struct FakeSeat(std::thread::Thread);

pub struct FakeCpu;
// SAFETY: the bodies answer for themselves when they come.
unsafe impl Arch for FakeCpu {
    type Regs = FakeRegs;
    type Extra = ();
    type Pte = FakePte;
    type Root = FakeRoot;
    type Flush = FakeFlush;

    /// Runs the test's own "program" up to its next call.
    fn enter_user(regs: &mut FakeRegs) -> Trap {
        todo!()
    }
    fn save_extra(_: &mut ()) {}
    fn load_extra(_: &()) {}
    unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
        todo!()
    }
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp {
        todo!()
    }
    const STACKS: usize = 1024;
    unsafe fn map_stack(
        place: usize,
        pages: [Frame; KernelStack::PAGES],
        table: Frame,
    ) -> (KernelStack, Option<Frame>) {
        todo!()
    }
    fn stack_at(place: usize) -> NonNull<u8> {
        todo!()
    }
    fn own_stack_use() -> StackUse {
        todo!()
    }
    unsafe fn new_root(table: Frame) -> FakeRoot {
        FakeRoot(table)
    }
    unsafe fn activate(root: &FakeRoot) {
        todo!()
    }
    fn activate_kernel() {
        todo!()
    }
    fn flush(root: &FakeRoot, range: VaRange) -> FakeFlush {
        todo!()
    }
    fn publish_entries() {}
    fn publish_code(_: Frame) {}
    fn window(frame: Frame) -> NonNull<u8> {
        todo!()
    }
    unsafe fn read_user(to: *mut u8, from: UserVa, len: usize) -> usize {
        todo!()
    }
    unsafe fn write_user(to: UserVa, from: *const u8, len: usize) -> usize {
        todo!()
    }
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
        todo!()
    }
    fn cpu() -> &'static CpuHead {
        todo!()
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
    fn halt(code: HaltCode) -> ! {
        todo!()
    }
}

#[derive(Clone)]
pub struct FakeRegs {
    pub pc: u64,
    pub sp: u64,
    /// The call's number and arguments. Its answer goes into the first.
    pub call: [u64; 3],
}
impl UserRegs for FakeRegs {
    fn start(pc: UserVa, sp: UserVa) -> Self {
        FakeRegs {
            pc: pc.get(),
            sp: sp.get(),
            call: [0; 3],
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
}
pub struct FakePte;
impl PteFormat for FakePte {
    fn encode(entry: Entry) -> u64 {
        todo!()
    }
    fn decode(raw: u64) -> Entry {
        todo!()
    }
}
pub struct FakeRoot(Frame);
pub struct FakeFlush;
impl Flush for FakeFlush {
    fn wait(self) {
        todo!()
    }
}
