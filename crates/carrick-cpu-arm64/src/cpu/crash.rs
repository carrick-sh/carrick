//! The last words of a kernel that can't go on: this CPU's crash record.
use super::window;
use carrick_arch::{CpuId, Gpa};
use carrick_wire::BootRecord;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::*};

/// As `DESIGN.md` 4.1 has it, until `carrick-wire` does.
#[repr(C, align(512))]
struct CrashRecord {
    text_len: AtomicU32,
    _pad: u32,
    thread: AtomicU64,
    /// pc, sp, frame, cause, address
    site: [AtomicU64; 5],
    text: [AtomicU8; 456],
}
const _: () = assert!(size_of::<CrashRecord>() == 512);

static RECORDS: AtomicU64 = AtomicU64::new(0);
pub(super) fn init(record: &BootRecord) {
    RECORDS.store(record.crash, Relaxed);
}
/// The kernel keeps `thread` up to date itself.
pub(super) fn write(cpu: CpuId, site: [u64; 5], text: &str) {
    let all = Gpa(RECORDS.load(Relaxed));
    // SAFETY: the loader made one for each CPU, and all their uses are atomic.
    let mine = unsafe {
        &*window(all)
            .as_ptr()
            .cast::<CrashRecord>()
            .add(cpu.0 as usize)
    };
    for (to, value) in mine.site.iter().zip(site) {
        to.store(value, Relaxed);
    }
    for (to, byte) in mine.text.iter().zip(text.bytes()) {
        to.store(byte, Relaxed);
    }
    // Last, so that a reader can tell what is whole.
    mine.text_len.store(text.len() as u32, Release);
}
