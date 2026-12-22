//! The last words of a kernel that can't go on: this CPU's crash record.
use super::window;
use carrick_arch::{CpuId, Gpa};
use carrick_wire::{BootRecord, CrashRecord};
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
