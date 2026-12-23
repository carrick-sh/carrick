//! Kernel threads on a fake CPU, and how a whole kernel starts and ends there.
#![expect(clippy::todo, reason = "1.1d: kernel threads")]
use carrick_arch::{HaltCode, KernelStack, SavedSp};

/// # Safety
/// As [`carrick_arch::Arch::switch`].
pub unsafe fn switch(_: *mut SavedSp, _: SavedSp) {
    todo!("1.1d: kernel threads")
}
pub fn prepare_stack(_: &mut KernelStack, _: extern "C" fn(usize) -> !, _: usize) -> SavedSp {
    todo!("1.1d: kernel threads")
}
pub fn doorbell() {
    todo!("1.1d: a host for the kernel")
}
pub fn halt(_: HaltCode) -> ! {
    todo!("1.1d: the end of a kernel")
}
