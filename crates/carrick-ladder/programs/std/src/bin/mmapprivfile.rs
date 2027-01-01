//! MAP_PRIVATE file-mapping contract: the observable semantics carrick's
//! private-file mmap must provide regardless of HOW it materializes the
//! mapping (eager snapshot today, host file-backed `MAP_PRIVATE|MAP_FIXED`
//! under the E1 lowering). Pinned before the lowering lands so it can catch
//! the lowering breaking the contract (Move-3 Task 5,
//! docs/superpowers/plans/2026-08-06-move3-amplification-ledger.md §2/E1).
//!
//! Clauses, each printed as its own line so a DIFF pinpoints the failing op:
//!   * map-time content: mapped bytes equal file bytes, at offset 0 and at a
//!     non-zero page-aligned offset, under PROT_READ|WRITE and read-only fd;
//!   * EOF zero tail: the last partially-backed page reads zero beyond EOF;
//!   * beyond-EOF fault: a page wholly beyond map-time EOF delivers SIGBUS
//!     (Linux BUS_ADRERR). At HEAD carrick's mmap-arena path zero-fills the
//!     whole range instead — that clause is the E1 red-first receipt;
//!   * COW privacy: a store through the mapping never reaches the file;
//!   * detachment for written pages: a later ftruncate through a second fd
//!     does not disturb a page the guest already COW'd by writing;
//!   * fd independence: the mapping outlives close(fd).
//!
//! Deliberately NOT pinned (divergent between Linux and carrick's documented
//! map-time-frozen contract, in one direction or the other, so no DIFF-free
//! line exists): reads of UNTOUCHED pages after an external truncate (Linux
//! SIGBUS, carrick keeps data), and file growth re-exposing formerly
//! beyond-EOF pages (Linux fault-time check, carrick map-time freeze).
//! Everything is page-size-relative: the native lane runs 16 KiB guest pages
//! against the oracle's 4 KiB, so no absolute offset may appear in output.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::ffi::CString;

const BOTH: i32 = libc::PROT_READ | libc::PROT_WRITE;

fn pattern(i: usize) -> u8 {
    ((i * 7) ^ (i >> 8)) as u8
}
/// A file with so many bytes of the pattern.
fn has(path: &CString, len: usize) -> i32 {
    let file = new(path);
    write(file, &(0..len).map(pattern).collect::<Vec<_>>());
    file
}
fn main() {
    let path = at("mmapprivfile_probe");
    let page = page();
    // Two whole pages and half a one. The mapping has a fourth, which is behind the end of the file.
    let len = 2 * page + page / 2;
    let file = has(&path, len);
    let there = map(file, 0, 4 * page, BOTH, libc::MAP_PRIVATE);
    let byte = |at: usize| unsafe { there.add(at).read_volatile() };
    let put = |at: usize, byte: u8| unsafe { there.add(at).write_volatile(byte) };

    let places = [0, 1, page - 1, page + 3, 2 * page, len - 1];
    println!("content={}", places.iter().all(|&i| byte(i) == pattern(i)));
    println!(
        "zeros_after_the_end={}",
        (len..3 * page).all(|i| byte(i) == 0)
    );
    let beyond = in_a_child(|| byte(3 * page + 8).into());
    println!("a_page_behind_the_end={}", how(beyond));

    // What is written here never gets into the file.
    put(page + 16, 0x5a);
    println!("store_in_the_map={:#x}", byte(page + 16));
    println!(
        "store_not_in_the_file={}",
        read_at(file, 1, page + 16) == [pattern(page + 16)]
    );
    // A page of one's own stays if the file is cut, but not where the file ends before it.
    put(0, 0x77);
    let other = open(&path, libc::O_RDWR);
    cut(other, 1);
    close(other);
    println!("own_page_with_the_end_in_it={:#x}", byte(0));
    unmap(there, 4 * page);
    close(file);
    remove(&path);

    // As a loader does it: only for reading, from the second page on, and the file is closed again.
    close(has(&path, len));
    let file = open(&path, libc::O_RDONLY);
    let there = map(file, page, page, libc::PROT_READ, libc::MAP_PRIVATE);
    close(file);
    remove(&path);
    let same = (0..page).all(|i| unsafe { there.add(i).read_volatile() } == pattern(page + i));
    println!("second_page_after_close={same}");
    unmap(there, page);
}
