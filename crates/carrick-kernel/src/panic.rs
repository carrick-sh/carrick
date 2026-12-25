//! The last words of a kernel that has contradicted itself.
#![deny(clippy::todo)]
use crate::boot::seen;
use carrick_arch::{Arch, HaltCode};
use carrick_wire::{BootRecord, CrashRecord};
use core::{
    fmt::{self, Write},
    panic::PanicInfo,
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
    let mut place = mine.last_words();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "what doesn't fit is left out"
    )]
    let _ = place.write_fmt(words);
    // Last, so that a reader can tell what is whole.
    place.end();
    A::halt(HaltCode::FATAL)
}
