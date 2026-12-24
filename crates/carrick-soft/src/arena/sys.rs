//! The crate's only mapping system calls. Every `mmap`, `mprotect` and
//! `munmap` this crate makes goes through here and is counted for its owner,
//! so a test reads what the host was actually asked to do rather than what a
//! caller reports.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Mapping system calls made for one owner: each one edits the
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
        (self.mmap)
            .strict_add(self.mprotect)
            .strict_add(self.munmap)
    }

    /// Calls between two snapshots of the same owner.
    pub fn since(self, earlier: Self) -> Self {
        Self {
            mmap: self.mmap.strict_sub(earlier.mmap),
            mprotect: self.mprotect.strict_sub(earlier.mprotect),
            munmap: self.munmap.strict_sub(earlier.munmap),
        }
    }
}

/// One owner's count of its own calls.
#[derive(Debug, Default)]
pub(crate) struct Counter {
    mmap: AtomicU64,
    mprotect: AtomicU64,
    munmap: AtomicU64,
}

impl Counter {
    pub(crate) fn now(&self) -> MappingCalls {
        MappingCalls {
            mmap: self.mmap.load(Relaxed),
            mprotect: self.mprotect.load(Relaxed),
            munmap: self.munmap.load(Relaxed),
        }
    }
}

/// # Safety
/// As for `libc::mmap`.
pub(crate) unsafe fn mmap(
    calls: &Counter,
    len: usize,
    prot: libc::c_int,
    flags: libc::c_int,
    fd: libc::c_int,
) -> Option<std::ptr::NonNull<u8>> {
    calls.mmap.fetch_add(1, Relaxed);
    // SAFETY: the caller upholds `mmap`'s contract; the kernel picks the address.
    let raw = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, flags, fd, 0) };
    if raw == libc::MAP_FAILED {
        return None;
    }
    std::ptr::NonNull::new(raw.cast())
}

/// # Safety
/// As for `libc::mprotect`.
pub(crate) unsafe fn mprotect(
    calls: &Counter,
    ptr: *mut u8,
    len: usize,
    prot: libc::c_int,
) -> bool {
    calls.mprotect.fetch_add(1, Relaxed);
    // SAFETY: the caller owns the whole live mapping.
    unsafe { libc::mprotect(ptr.cast(), len, prot) == 0 }
}

/// # Safety
/// As for `libc::munmap`.
pub(crate) unsafe fn munmap(calls: &Counter, ptr: *mut u8, len: usize) {
    calls.munmap.fetch_add(1, Relaxed);
    // SAFETY: the caller owns the whole live mapping and nothing uses it again.
    unsafe {
        let _ = libc::munmap(ptr.cast(), len);
    }
}
