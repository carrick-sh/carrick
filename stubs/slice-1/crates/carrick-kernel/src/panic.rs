//! A panic's last words.
use carrick_arch::{Arch, Frame, PAGE};
use carrick_wire::{BootRecord, CrashRecord};
use core::panic::PanicInfo;

/// For the kernel file's panic handler. It needs only the boot record, so it works before there is a
/// kernel. Fills this CPU's crash record, and halts with `FATAL`.
pub fn panicked<A: Arch>(record: &'static BootRecord, info: &PanicInfo<'_>) -> ! {
    todo!()
}
