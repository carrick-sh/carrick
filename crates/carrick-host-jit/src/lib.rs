//! `carrick-host-jit` — host executable memory for the soft CPUs' translated
//! blocks, shared by every ISA (moved whole from `carrick-softcpu-x86`,
//! #1236). Translated blocks go into the shared [`CodeArena`] (#3710): its
//! regions are mapped read and execute only and never writable at all. The
//! few one-off buffers that are not per block use [`JitCodeBuffer`], whose
//! code is written while the mapping is RW and published RX; neither is
//! ever writable and executable at once. Publication works on
//! x86_64 and Linux arm64 hosts; every other host, macOS arm64 included, is
//! refused with [`PublishError::UnsupportedHost`] (see `publish.rs`).

mod arena;
mod publish;
mod sys;

pub use arena::{
    ArenaCensus, ArenaCode, ArenaError, CodeArena, MAX_BLOCK_BYTES, REGION_BYTES, REGION_GRAIN,
    SLOT_QUANTUM,
};
pub use publish::PublishError;
use publish::publish_instructions;
use std::ptr::NonNull;
pub use sys::{MappingCalls, mapping_calls};

#[doc(hidden)]
#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    pub static JIT_ALLOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub static FAIL_SMALL_JIT: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-hooks"))]
fn inject_small_jit_failure(capacity: usize, publish: bool) -> bool {
    capacity == 4096
        && FAIL_SMALL_JIT.with(|fault| {
            if fault.get() == Some(publish) {
                fault.set(None);
                true
            } else {
                false
            }
        })
}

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
            publications: self.publications - earlier.publications,
            mprotect_calls: self.mprotect_calls - earlier.mprotect_calls,
            icache_syncs: self.icache_syncs - earlier.icache_syncs,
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
}

// SAFETY: `JitCodeBuffer` owns a private `mmap` allocation not shared across threads without sync.
unsafe impl Send for JitCodeBuffer {}

impl JitCodeBuffer {
    /// Allocate a host executable scratch buffer of `capacity` bytes.
    pub fn new(capacity: usize) -> Option<Self> {
        let cap = capacity.max(4096).checked_add(4095)? & !4095;
        #[cfg(any(test, feature = "test-hooks"))]
        {
            JIT_ALLOCATIONS.with(|count| count.set(count.get() + 1));
            if inject_small_jit_failure(cap, false) {
                return None;
            }
        }
        let prot = libc::PROT_READ | libc::PROT_WRITE;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANON;
        // SAFETY: anonymous private host allocation for translated block bytes only.
        let ptr = unsafe { sys::mmap(cap, prot, flags, -1) }?;
        Some(Self {
            ptr,
            capacity: cap,
            cursor: 0,
            executable: false,
            work: PublicationWork::default(),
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
    /// ([`PublishError::UnsupportedHost`]): no address is ever handed out for
    /// bytes this host has not made visible to instruction fetch.
    pub fn publish(&mut self, bytes: &[u8]) -> Option<u64> {
        #[cfg(any(test, feature = "test-hooks"))]
        if inject_small_jit_failure(self.capacity, true) {
            return None;
        }
        if bytes.is_empty() || bytes.len() > self.capacity {
            return None;
        }
        if self.executable {
            self.work.mprotect_calls += 1;
            // SAFETY: the exclusive owner holds the entire live mmap allocation.
            if !unsafe {
                sys::mprotect(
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
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len()) };
        publish_instructions(dst, bytes.len()).ok()?;
        if cfg!(all(target_arch = "aarch64", target_os = "linux")) {
            self.work.icache_syncs += 1;
        }
        self.cursor += (bytes.len() + 15) & !15;
        self.work.mprotect_calls += 1;
        // SAFETY: publication is complete and no mutable pointer escapes this owner.
        if !unsafe {
            sys::mprotect(
                self.ptr.as_ptr(),
                self.capacity,
                libc::PROT_READ | libc::PROT_EXEC,
            )
        } {
            return None;
        }
        self.executable = true;
        self.work.publications += 1;
        Some(dst as u64)
    }
}

impl Drop for JitCodeBuffer {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.capacity` came from `mmap` in `Self::new`.
        unsafe { sys::munmap(self.ptr.as_ptr(), self.capacity) };
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// The publication cfg witness, macOS side: macOS arm64 has no native
    /// publication in this crate (the HVF lane owns macOS JIT), so the leaf
    /// refuses with the typed error and the buffer hands out no address. It
    /// issues no cache maintenance and executes nothing.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn macos_arm64_refuses_publication_with_a_typed_error() {
        let bytes = [0u8; 64];
        assert_eq!(
            publish_instructions(bytes.as_ptr(), bytes.len()),
            Err(PublishError::UnsupportedHost)
        );
        let mut jit = JitCodeBuffer::new(4096).unwrap();
        assert_eq!(jit.publish(&[1, 2, 3]), None);
    }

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

    /// The aarch64 publication witness: run a published function, rewrite it
    /// in place with a different constant and run it again. Executes only on
    /// a Linux arm64 host (the hosted ubuntu-24.04-arm job).
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    #[test]
    fn republished_code_at_the_same_address_runs_the_new_bytes() {
        /// MOVZ W0, #imm16 (C6.2.193, sf=0, hw=0); RET (C6.2.219).
        fn returning(value: u16) -> Vec<u8> {
            let mut image = vec![0u8; 4096];
            image[..4].copy_from_slice(&(0x5280_0000u32 | (u32::from(value) << 5)).to_le_bytes());
            image[4..8].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
            image
        }
        let mut jit = JitCodeBuffer::new(4096).unwrap();
        let call = |entry: u64| {
            // SAFETY: `entry` is a just-published RX AAPCS64 function taking
            // no arguments and returning w0; the buffer outlives the call.
            let f = unsafe { std::mem::transmute::<usize, extern "C" fn() -> u32>(entry as usize) };
            f()
        };
        let first = jit.publish(&returning(0x1234)).unwrap();
        assert_eq!(call(first), 0x1234);
        let second = jit.publish(&returning(0xbeef)).unwrap();
        assert_eq!(
            second, first,
            "the full-capacity image must reuse the address"
        );
        assert_eq!(call(second), 0xbeef);
    }
}
