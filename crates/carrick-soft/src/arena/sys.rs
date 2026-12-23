//! The crate's only mapping system calls. Every `mmap`, `mprotect` and
//! `munmap` this crate makes goes through here and is counted on the calling
//! thread, so the cost contract (`softcpu.code-residency`, #3710) reads what
//! the host was actually asked to do rather than what a caller reports.

use std::cell::Cell;

/// Mapping system calls made by this crate on one thread: each one edits the
/// process's address space, and an edit of executable pages is a TLB
/// shootdown to every sibling thread.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MappingCalls {
    pub mmap: u64,
    pub mprotect: u64,
    pub munmap: u64,
}

impl MappingCalls {
    /// All mapping calls.
    pub fn total(self) -> u64 {
        self.mmap + self.mprotect + self.munmap
    }

    /// Calls between two snapshots taken on the same thread.
    pub fn since(self, earlier: Self) -> Self {
        Self {
            mmap: self.mmap - earlier.mmap,
            mprotect: self.mprotect - earlier.mprotect,
            munmap: self.munmap - earlier.munmap,
        }
    }
}

thread_local! {
    static CALLS: Cell<MappingCalls> = const {
        Cell::new(MappingCalls { mmap: 0, mprotect: 0, munmap: 0 })
    };
}

/// The mapping calls this crate has made on the calling thread.
pub fn mapping_calls() -> MappingCalls {
    CALLS.with(Cell::get)
}

fn count(bump: impl FnOnce(&mut MappingCalls)) {
    // A thread that is exiting has no counter left; the call still happens.
    let _ = CALLS.try_with(|calls| {
        let mut now = calls.get();
        bump(&mut now);
        calls.set(now);
    });
}

/// # Safety
/// As for `libc::mmap`.
pub(crate) unsafe fn mmap(
    len: usize,
    prot: libc::c_int,
    flags: libc::c_int,
    fd: libc::c_int,
) -> Option<std::ptr::NonNull<u8>> {
    count(|calls| calls.mmap += 1);
    // SAFETY: the caller upholds `mmap`'s contract; the kernel picks the address.
    let raw = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, flags, fd, 0) };
    if raw == libc::MAP_FAILED {
        return None;
    }
    std::ptr::NonNull::new(raw.cast())
}

/// # Safety
/// As for `libc::mprotect`.
pub(crate) unsafe fn mprotect(ptr: *mut u8, len: usize, prot: libc::c_int) -> bool {
    count(|calls| calls.mprotect += 1);
    // SAFETY: the caller owns the whole live mapping.
    unsafe { libc::mprotect(ptr.cast(), len, prot) == 0 }
}

/// # Safety
/// As for `libc::munmap`.
pub(crate) unsafe fn munmap(ptr: *mut u8, len: usize) {
    count(|calls| calls.munmap += 1);
    // SAFETY: the caller owns the whole live mapping and nothing uses it again.
    unsafe {
        let _ = libc::munmap(ptr.cast(), len);
    }
}
