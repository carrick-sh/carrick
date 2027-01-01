//! `MAP_PRIVATE` file-tracking probe: a private mapping's copy-on-write copy
//! is created per page on first store, so a page the mapping has NOT dirtied
//! keeps reading the file's live page cache and observes a later write(2) to
//! the file, while a dirtied page keeps its private copy. Exercised against
//! both a `memfd` and a regular file so the two inode kinds are recorded
//! side by side.
//!
//! Covers, per inode kind:
//! 1. The mapping sees the file's contents at map time.
//! 2. A store through the mapping stays out of the file.
//! 3. A `pwrite` to a page the mapping has only read is visible through the
//!    mapping (the clean page still tracks the file).
//! 4. A `pwrite` to a page the mapping has dirtied is NOT visible through the
//!    mapping (the private copy is detached).
//!
//! Deterministic: booleans only via `report!`; no fork, bounded by an alarm.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn asks(who: &str, file: i32) {
    let (page, len) = (page(), 4 * page());
    cut(file, len);
    write_at(file, &[0x5a], 0);
    write_at(file, &[0x6b], page + 7);
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let own = map(file, 0, len, both, libc::MAP_PRIVATE);
    let get = |at: usize| unsafe { own.add(at).read_volatile() };
    // Both pages are looked at before anybody writes.
    println!("{who}_sees={:x?}", [get(0), get(page + 7)]);
    unsafe { own.write_volatile(0x22) };
    write_at(file, &[0x33], page + 8);
    write_at(file, &[0x44], 1);
    println!("{who}_read_page_has_the_new_byte={:#x}", get(page + 8));
    println!("{who}_own_page={:x?}", [get(0), get(1)]);
    println!("{who}_file={:x?}", read_at(file, 2, 0));
    unmap(own, len);
    close(file);
}
fn main() {
    let name = c"privatetrack".as_ptr();
    let how = libc::MFD_CLOEXEC;
    asks(
        "memfd",
        must(unsafe { libc::syscall(libc::SYS_memfd_create, name, how) }) as i32,
    );
    let path = at("mmapprivatefiletrack");
    let file = new(&path);
    remove(&path);
    asks("file", file);
}
