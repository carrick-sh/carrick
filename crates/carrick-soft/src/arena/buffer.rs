//! One-off buffers of machine code that aren't blocks: the way into translated code, and the leaves that run
//! one instruction. The code is written while the mapping is writable, and runs once it no longer is.

use super::{publish::publish_instructions, sys};
use crate::count::Tally as _;
use std::ptr::NonNull;

/// Publication work performed by a JIT buffer over its lifetime.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PublicationWork {
    /// Blocks successfully made executable.
    pub publications: u64,
    /// Host protection changes attempted (RW and RX).
    pub mprotect_calls: u64,
    /// AArch64 instruction-cache synchronization sequences. The number of
    /// individual cache-line operations depends on the host's coherence bits.
    pub icache_syncs: u64,
}

impl PublicationWork {
    /// Work between two snapshots of the same buffer.
    pub fn since(self, earlier: Self) -> Self {
        Self {
            publications: self.publications.strict_sub(earlier.publications),
            mprotect_calls: self.mprotect_calls.strict_sub(earlier.mprotect_calls),
            icache_syncs: self.icache_syncs.strict_sub(earlier.icache_syncs),
        }
    }
}

/// Host executable scratch buffer for translated blocks (never maps guest VAs).
pub struct JitCodeBuffer {
    ptr: NonNull<u8>,
    capacity: usize,
    cursor: usize,
    executable: bool,
    work: PublicationWork,
    calls: sys::Counter,
}

// SAFETY: `JitCodeBuffer` owns a private `mmap` allocation not shared across threads without sync.
unsafe impl Send for JitCodeBuffer {}

impl JitCodeBuffer {
    /// Allocate a host executable scratch buffer of `capacity` bytes.
    pub fn new(capacity: usize) -> Option<Self> {
        let cap = capacity.max(4096).checked_add(4095)? & !4095;
        let prot = libc::PROT_READ | libc::PROT_WRITE;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANON;
        let calls = sys::Counter::default();
        // SAFETY: anonymous private host allocation for translated block bytes only.
        let ptr = unsafe { sys::mmap(&calls, cap, prot, flags, -1) }?;
        Some(Self {
            ptr,
            capacity: cap,
            cursor: 0,
            executable: false,
            work: PublicationWork::default(),
            calls,
        })
    }

    pub fn publication_work(&self) -> PublicationWork {
        self.work
    }

    /// Bytes this buffer maps, page rounding included: what it holds of the
    /// host's memory until it is dropped and unmapped.
    pub fn mapped_bytes(&self) -> usize {
        self.capacity
    }

    /// Publish under W^X, returning an RX address only after mprotect succeeds.
    /// The owner must ensure no previously published code is executing while
    /// this exclusive publication changes the mapping back to RW. Returns
    /// `None` on a host without instruction publication
    /// (`PublishError::UnsupportedHost`): no address is ever handed out for
    /// bytes this host has not made visible to instruction fetch.
    pub fn publish(&mut self, bytes: &[u8]) -> Option<u64> {
        if bytes.is_empty() || bytes.len() > self.capacity {
            return None;
        }
        let aligned = bytes.len().checked_next_multiple_of(16)?;
        if self.executable {
            self.work.mprotect_calls.up(1);
            // SAFETY: the exclusive owner holds the entire live mmap allocation.
            if !unsafe {
                sys::mprotect(
                    &self.calls,
                    self.ptr.as_ptr(),
                    self.capacity,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            } {
                return None;
            }
            self.executable = false;
        }
        if self.cursor.checked_add(bytes.len())? > self.capacity {
            self.cursor = 0;
        }
        // SAFETY: `self.cursor + bytes.len() <= self.capacity`.
        let dst = unsafe { self.ptr.as_ptr().add(self.cursor) };
        // SAFETY: as above, and the mapping is writable now. `bytes` isn't in it, because nobody has a
        // reference into it.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len()) };
        publish_instructions(dst, bytes.len()).ok()?;
        if cfg!(all(target_arch = "aarch64", target_os = "linux")) {
            self.work.icache_syncs.up(1);
        }
        self.cursor = self.cursor.strict_add(aligned);
        self.work.mprotect_calls.up(1);
        // SAFETY: publication is complete and no mutable pointer escapes this owner.
        if !unsafe {
            sys::mprotect(
                &self.calls,
                self.ptr.as_ptr(),
                self.capacity,
                libc::PROT_READ | libc::PROT_EXEC,
            )
        } {
            return None;
        }
        self.executable = true;
        self.work.publications.up(1);
        Some(dst as u64)
    }
}

impl Drop for JitCodeBuffer {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.capacity` came from `mmap` in `Self::new`.
        unsafe { sys::munmap(&self.calls, self.ptr.as_ptr(), self.capacity) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The publication cfg witness, Linux side: both Linux hosts this crate
    /// builds for (x86_64 and arm64) publish natively, so a cfg change that
    /// drops either one from the native arms fails here.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_hosts_publish_natively() {
        let bytes = [0u8; 256];
        assert_eq!(publish_instructions(bytes.as_ptr(), bytes.len()), Ok(()));
    }

    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_os = "linux")
    ))]
    #[test]
    fn publish_copies_at_aligned_cursor_and_refuses_bad_sizes() {
        let mut jit = JitCodeBuffer::new(4096).unwrap();
        assert_eq!(jit.mapped_bytes(), 4096);
        assert_eq!(JitCodeBuffer::new(4097).unwrap().mapped_bytes(), 8192);
        let first = jit.publish(&[1, 2, 3]).unwrap();
        let second = jit.publish(&[4, 5]).unwrap();
        assert_eq!(second - first, 16);
        // SAFETY: both ranges were just published into the live RX mapping,
        // which stays readable.
        let read =
            |at: u64, n: usize| unsafe { std::slice::from_raw_parts(at as *const u8, n) }.to_vec();
        assert_eq!(read(first, 3), [1, 2, 3]);
        assert_eq!(read(second, 2), [4, 5]);
        assert_eq!(jit.publish(&[]), None);
        assert_eq!(jit.publish(&[0; 4097]), None);
        assert_eq!(
            jit.publication_work(),
            PublicationWork {
                publications: 2,
                mprotect_calls: 3,
                icache_syncs: if cfg!(target_arch = "aarch64") { 2 } else { 0 },
            }
        );
        // A full-capacity image wraps the cursor to the start of the mapping.
        let whole = jit.publish(&[7; 4096]).unwrap();
        assert_eq!(jit.publish(&[9; 4096]).unwrap(), whole);
        assert_eq!(read(whole, 4096), [9; 4096]);
    }
}
