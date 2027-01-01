//! `mremap(MREMAP_MAYMOVE|MREMAP_FIXED)` of one page inside a `MAP_SHARED`
//! file mapping to a fixed destination inside the same mapping.
//!
//! Stands in for LTP `mremap06` (the vma_merge pgoff reproducer), which
//! TBROKs at its first mremap under carrick.
//!
//! Invariants encoded, all boolean:
//!
//!   * The fixed move of page 1 onto page 3 of a four-page shared file
//!     mapping succeeds and returns the destination address.
//!   * The moved page still shows page 1's file content at the destination
//!     (a shared mapping keeps its file offset when moved).
//!   * A write through the moved page reaches the file at page 1's offset.
//!   * Moving it back with the same flags succeeds.
//!
//! Deterministic output: booleans only.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let (path, page) = (at("mremapfixedshared.dat"), page());
    let file = new(&path);
    for nth in 0..4 {
        write(file, &vec![0x10 + nth; page]);
    }
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, 4 * page, both, libc::MAP_SHARED);
    let nth = |nth: usize| unsafe { there.add(nth * page) };
    let moves = |from: *mut u8, to: *mut u8| {
        let how = libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED;
        let now = unsafe { libc::mremap(from.cast(), page, page, how, to) };
        assert_ne!(now, libc::MAP_FAILED, "mremap: errno {}", errno());
        now.cast::<u8>() == to
    };
    // The second page goes over the fourth, and is still the second one of the file. Nothing is printed until it is back: to print may take
    // memory, and that could come to where the second page was.
    let moved = moves(nth(1), nth(3));
    let shows = unsafe { nth(3).read_volatile() };
    let left = in_a_child(|| unsafe { nth(1).read_volatile() }.into());
    unsafe { nth(3).write_volatile(0x77) };
    let in_the_file = [1, 3].map(|nth| {
        let mut byte = 0_u8;
        let from = (nth * page) as i64;
        must(unsafe { libc::pread(file, (&raw mut byte).cast(), 1, from) });
        byte
    });
    let back = moves(nth(3), nth(1));
    let gone = in_a_child(|| unsafe { nth(3).read_volatile() }.into());
    println!("moved={moved} shows={shows:#x}");
    println!("left_behind={}", how(left));
    println!("file={in_the_file:x?}");
    println!("moved_back={back} shows={:#x}", unsafe {
        nth(1).read_volatile()
    });
    println!("left_behind={}", how(gone));
    // The fourth page isn't ours any more.
    unmap(there, 3 * page);
    close(file);
    remove(&path);
}
