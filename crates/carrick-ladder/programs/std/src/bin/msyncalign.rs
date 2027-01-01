//! `msync(2)` requires a page-aligned start address; a non-page-aligned addr is
//! EINVAL on Linux. CPython's `mmap.flush(offset, size)` maps straight onto
//! `msync(data + offset, size, MS_SYNC)`, so `flush(1, n)` must raise OSError —
//! `test_mmap.test_flush_return_value` asserts exactly that on Linux.
//!
//! carrick's msync handler accepted any address (it looked up the mapping by
//! base and wrote back, ignoring sub-page misalignment), so `flush(1, n)`
//! silently succeeded. INVARIANT: msync with a non-page-aligned address returns
//! EINVAL; with an aligned address it succeeds.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let page = page();
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(
        -1,
        0,
        2 * page,
        both,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
    );
    let asks = |from: usize, len: usize, how: i32| {
        refused(unsafe { libc::msync(there.add(from).cast(), len, how) })
    };
    println!("aligned={}", asks(0, page, libc::MS_SYNC));
    println!(
        "unaligned_einval={}",
        asks(1, page, libc::MS_SYNC) == libc::EINVAL
    );
    println!("len1={}", asks(0, 1, libc::MS_SYNC));
    println!("len0={}", asks(0, 0, libc::MS_SYNC));
    let twice = libc::MS_SYNC | libc::MS_ASYNC;
    println!(
        "sync_and_async_einval={}",
        asks(0, page, twice) == libc::EINVAL
    );
    println!("bad_flag_einval={}", asks(0, page, 8) == libc::EINVAL);
    unmap(unsafe { there.add(page) }, page);
    println!(
        "hole_enomem={}",
        asks(0, 2 * page, libc::MS_SYNC) == libc::ENOMEM
    );
    unmap(there, page);
}
