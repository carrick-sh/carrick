//! The last words of a kernel that has contradicted itself.
#![deny(clippy::todo)]
use crate::boot::seen;
use carrick_arch::{Arch, HaltCode};
use carrick_wire::{BootRecord, CrashRecord};
use core::{
    fmt::{self, Write},
    panic::PanicInfo,
    sync::atomic::Ordering::{Relaxed, Release},
};

/// For a kernel file's panic handler. It stops the machine, and leaves `info` in this CPU's crash record,
/// beside the number of the thread. It needs only the boot record, so there needn't be a kernel yet.
pub fn panicked<A: Arch>(record: &BootRecord, info: &PanicInfo<'_>) -> ! {
    let all = seen::<A>(record.crash).cast::<CrashRecord>();
    // SAFETY: the loader made one for each CPU, and all their uses are atomic.
    let mine = unsafe { all.add(A::cpu().id.0 as usize).as_ref() };
    last_words::<A>(mine, format_args!("{info}"))
}
/// `mine` is this CPU's.
pub(crate) fn last_words<A: Arch>(mine: &'static CrashRecord, words: fmt::Arguments<'_>) -> ! {
    let mut place = Words(mine, 0);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "what doesn't fit is left out"
    )]
    let _ = place.write_fmt(words);
    // Last, so that a reader can tell what is whole.
    mine.text_len.store(place.1, Release);
    A::halt(HaltCode::FATAL)
}
/// The record, and how many bytes there are.
struct Words(
    &'static CrashRecord,
    /// Bare: a count of bytes.
    u32,
);
impl Write for Words {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            let place = self.0.text.get(self.1 as usize).ok_or(fmt::Error)?;
            place.store(byte, Relaxed);
            self.1 += 1;
        }
        Ok(())
    }
}
