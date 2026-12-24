//! V8-style mmap alignment and MADV_DONTFORK probe.
//!
//! Node/V8 reserves slightly more memory than it needs, rounds the returned
//! base up to an alignment boundary, asks the kernel not to inherit the mapping
//! across fork (`MADV_DONTFORK`), then `munmap`s the prefix/suffix. The syscall
//! contract is simple: mmap must never report a low 32-bit sentinel-like value
//! as success, MADV_DONTFORK is an accepted advisory hint, and the unmaps around
//! the aligned allocation must succeed. What is left is memory: its first and its last byte are 0, and then what we write.

use conformance_probes::report;
use std::ffi::c_void;

const PAGE: usize = 4096;
const SIZE: usize = 0x40000;
const ALIGNMENT: usize = 0x40000;
const REQUEST_SIZE: usize = SIZE + (ALIGNMENT - PAGE);
const MADV_DONTFORK: i32 = 10;

fn align_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

fn main() {
    let mut mmap_ok = true;
    let mut no_low32_success = true;
    let mut madv_dontfork_accepted = true;
    let mut prefix_suffix_unmap_ok = true;
    let mut aligned_part_is_memory = true;

    for i in 0..64usize {
        let hint = ((0x2000_0000usize + i * 0x1f00_0000usize) & 0x3fff_fff000usize) as *mut c_void;
        let ptr = unsafe {
            libc::mmap(
                hint,
                REQUEST_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            mmap_ok = false;
            continue;
        }
        let base = ptr as usize;
        if base == 0xffff_ffff {
            no_low32_success = false;
        }

        if unsafe { libc::madvise(ptr, REQUEST_SIZE, MADV_DONTFORK) } != 0 {
            madv_dontfork_accepted = false;
        }

        let aligned = align_up(base, ALIGNMENT);
        if aligned != base {
            let prefix = aligned - base;
            if unsafe { libc::munmap(ptr, prefix) } != 0 {
                prefix_suffix_unmap_ok = false;
            }
        }
        let remaining = REQUEST_SIZE - (aligned - base);
        if remaining != SIZE {
            let suffix = remaining - SIZE;
            let suffix_ptr = (aligned + SIZE) as *mut c_void;
            if unsafe { libc::munmap(suffix_ptr, suffix) } != 0 {
                prefix_suffix_unmap_ok = false;
            }
        }
        for at in [aligned, aligned + SIZE - 1] {
            let at = at as *mut u8;
            aligned_part_is_memory &= unsafe { at.read_volatile() } == 0;
            unsafe { at.write_volatile(i as u8 + 1) };
        }
        for at in [aligned, aligned + SIZE - 1] {
            aligned_part_is_memory &= unsafe { (at as *const u8).read_volatile() } == i as u8 + 1;
        }
        if unsafe { libc::munmap(aligned as *mut c_void, SIZE) } != 0 {
            prefix_suffix_unmap_ok = false;
        }
    }

    report!(
        mmap_ok = mmap_ok,
        no_low32_success = no_low32_success,
        madv_dontfork_accepted = madv_dontfork_accepted,
        prefix_suffix_unmap_ok = prefix_suffix_unmap_ok,
        aligned_part_is_memory = aligned_part_is_memory,
    );
}
