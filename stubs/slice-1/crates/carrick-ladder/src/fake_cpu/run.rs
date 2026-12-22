//! Threads, and how a machine starts and ends.
use super::{FakeFlush, FakePte, FakeRoot, Setup};
use carrick_arch::*;
use carrick_wire::{BootRecord, CrashRecord};
use std::ptr::NonNull;

pub struct FakeCpu;
impl FakeCpu {
    /// Starts every CPU at `main`, as a CPU leaf does, and returns when one of them halts. Only once in a
    /// process: see [`alone`](crate::alone()).
    pub fn boot(setup: Setup, main: fn(&'static BootRecord, CpuId) -> !) -> (HaltCode, &'static BootRecord) {
        todo!()
    }
}
/// One step of a user program: three words, 24 bytes. `enter_user` reads the next one through the page
/// tables, so the page has to be there and be executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// A system call: its number, below 2⁶³, and two arguments. The answer goes into the first word of
    /// [`FakeRegs::call`].
    Call([u64; 3]),
    /// Reads a user address, or writes to it, as an ordinary instruction would.
    Load(u64),
    Store(u64, u64),
    /// Goes `back` steps, `times` times. Then goes on.
    Repeat { back: u64, times: u64 },
    /// Goes `back` steps unless the last answer was at least `n`.
    Until { back: u64, n: u64 },
}
impl Step {
    pub const fn words(self) -> [u64; 3] {
        const OWN: u64 = 1 << 63;
        match self {
            Step::Call(words) => words,
            Step::Load(at) => [OWN, at, 0],
            Step::Store(at, value) => [OWN | 1, at, value],
            Step::Repeat { back, times } => [OWN | 2, back, times],
            Step::Until { back, n } => [OWN | 3, back, n],
        }
    }
    /// `None` is an undefined instruction.
    pub const fn read(words: [u64; 3]) -> Option<Step> {
        todo!()
    }
}
#[derive(Clone)]
pub struct FakeRegs {
    pub pc: u64,
    pub sp: u64,
    /// The call's number and arguments. Its answer goes into the first.
    pub call: [u64; 3],
    /// How often the current `Repeat` has gone back.
    pub turns: u64,
}
impl UserRegs for FakeRegs {
    fn start(pc: UserVa, sp: UserVa) -> Self {
        FakeRegs { pc: pc.get(), sp: sp.get(), call: [0; 3], turns: 0 }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
}
// SAFETY: the bodies answer for themselves when they come.
unsafe impl Arch for FakeCpu {
    type Regs = FakeRegs;
    type Extra = ();
    type Pte = FakePte;
    type Root = FakeRoot;
    type Flush = FakeFlush;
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
    unsafe fn activate(root: &FakeRoot) {
        todo!()
    }
    fn activate_kernel() {
        todo!()
    }
    fn flush(root: &FakeRoot, range: VaRange) -> FakeFlush {
        todo!()
    }
    fn publish_code(_: Frame) {}
    fn window(frame: Frame) -> NonNull<u8> {
        todo!()
    }
    unsafe fn copy_user(to: *mut u8, from: *const u8, len: usize) -> usize {
        todo!()
    }
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
        todo!()
    }
    fn cpu() -> &'static CpuHead {
        &super::here().head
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
