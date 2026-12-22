//! Kernel threads, and how a machine of them starts and ends (1.1d).
use super::{FakeCpu, Setup};
use carrick_arch::*;
use carrick_wire::BootRecord;

impl FakeCpu {
    /// Starts every CPU at `main`, as a CPU leaf does, and returns when one of them halts. Only once in a
    /// process: see [`alone`](crate::alone()).
    pub fn boot(setup: Setup, main: fn(&'static BootRecord, CpuId) -> !) -> (HaltCode, &'static BootRecord) {
        todo!()
    }
}
/// Gives this CPU to `to`'s host thread, and parks this one until somebody gives it a CPU.
///
/// # Safety
/// As for [`Arch::switch`].
pub(super) unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
    todo!()
}
pub(super) fn prepare(stack: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp {
    todo!()
}
pub(super) fn halt(code: HaltCode) -> ! {
    todo!()
}
