//! Isolation probe for the MAP_SHARED-file alias-mapping HV_ERROR: does a
//! multi-page (32 KiB / 16 KiB-granule × 2) live file mapping succeed where a
//! single-page one does? Maps a 16 KiB then a 32 KiB MAP_SHARED file region and
//! reports success + read-back. Deterministic booleans only.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

const RW: i32 = libc::PROT_READ | libc::PROT_WRITE;

fn test(tag: &str, len: usize, prot: i32, only_reads: bool) {
    let path = at(&format!("as_{tag}"));
    let mut fd = new(&path);
    cut(fd, len);
    if only_reads {
        close(fd);
        fd = open(&path, libc::O_RDONLY);
    }
    let m = map(fd, 0, len, prot, libc::MAP_SHARED);
    println!("{tag}_mmap_ok=true");
    let last = len - 16;
    if prot & libc::PROT_WRITE != 0 {
        let marker = *b"ALIASSIZE_MARK!!";
        unsafe {
            core::ptr::copy_nonoverlapping(marker.as_ptr(), m.add(last), 16);
            must(libc::msync(m.cast(), len, libc::MS_SYNC));
        }
        println!("{tag}_writeback_ok={}", read_at(fd, 16, last) == marker);
    } else {
        let zeros = (0..16).all(|i| unsafe { m.add(last + i).read_volatile() } == 0);
        println!("{tag}_zeros_ok={zeros}");
    }
    unmap(m, len);
    close(fd);
    remove(&path);
}
fn main() {
    // Two regions high up, where a loader puts a program and its interpreter.
    for (tag, address) in [("hi512g", 0x80_0000_0000usize), ("hi4g", 0x1_0000_0000)] {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;
        let m = unsafe { libc::mmap(address as *mut _, 64 * 1024, RW, flags, -1, 0) };
        println!("{tag}_fixed_ok={}", m as usize == address);
    }
    test("ro16k", 16 * 1024, libc::PROT_READ, false);
    test("rw16k", 16 * 1024, RW, false);
    test("ro32k", 32 * 1024, libc::PROT_READ, false);
    test("rw32k", 32 * 1024, RW, false);
    // A length that ends within a page.
    test("ro27k", 0x6994, libc::PROT_READ, false);
    test("ro27k_rdonlyfd", 0x6994, libc::PROT_READ, true);
}
