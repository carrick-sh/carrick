//! The last words of a kernel that can't go on: this CPU's crash record.
use super::{X86, here, window};
use carrick_arch::{Arch, CpuId, Gpa, HaltCode};
use carrick_wire::{BootRecord, CrashRecord, wrong};
use core::sync::atomic::{AtomicU64, Ordering::*};

static RECORDS: AtomicU64 = AtomicU64::new(0);
pub(super) fn init(record: &BootRecord) {
    RECORDS.store(record.crash, Relaxed);
}
/// `site` is the program counter, the stack pointer, the frame pointer, and the CPU's own words for
/// the cause and the address. The kernel keeps the thread up to date itself.
pub(super) fn write(cpu: CpuId, site: [u64; 5], text: &str) {
    let base = RECORDS.load(Relaxed);
    if base == 0 {
        return;
    }
    let all = window(Gpa(base)).cast::<CrashRecord>();
    // SAFETY: the loader made one for each CPU, and all their uses are atomic.
    let mine = unsafe { all.add(cpu.0 as usize).as_ref() };
    for (to, value) in mine.site.iter().zip(site) {
        to.store(value, Relaxed);
    }
    for (to, byte) in mine.text.iter().zip(text.bytes()) {
        to.store(byte, Relaxed);
    }
    // Last, so that a reader can tell what is whole.
    mine.text_len
        .store(u32::try_from(text.len()).unwrap_or(u32::MAX), Release);
}
/// A law about what the CPU layer finds before it calls the kernel. The kernel file's panic handler doesn't know
/// yet where its words go, so `check` would lose them.
#[expect(clippy::fn_params_excessive_bools, reason = "as for `check`")]
pub(super) fn holds(law: bool, why: &str) {
    if !law {
        if !wrong!(LawBreaksInSilence) {
            write(here().head.id, [0; 5], why);
        }
        X86::halt(HaltCode::FATAL)
    }
}
