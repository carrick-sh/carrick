//! `mremap` must shrink a MAP_SHARED mapping (file-backed OR anonymous) in
//! place. CPython's `mmap.resize(smaller)` does exactly this:
//! `test_mmap.test_basic` resizes a MAP_SHARED FILE mapping down and
//! `test_resize_past_pos` resizes a MAP_SHARED ANONYMOUS `mmap.mmap(-1, n)`
//! down. The test only tolerates success or SystemError — never the OSError
//! (EINVAL) carrick used to raise.
//!
//! carrick backs a MAP_SHARED file mmap with a high-VA host alias and a
//! MAP_SHARED anonymous mmap with a shared-aperture region; neither lives in the
//! mmap arena, so mremap's arena range-check rejected both with EINVAL. A
//! resize-DOWN keeps the backing at its address with a smaller logical size and
//! must just succeed. (Distinct from `mremapshrink`, which covers the arena
//! MAP_PRIVATE|ANON path and additionally asserts the freed tail is unmapped.)
//!
//! INVARIANT: shrinking either MAP_SHARED mapping via mremap returns a valid
//! address whose surviving prefix is still readable.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn shrinks(who: &str, file: i32, flags: i32) {
    let page = page();
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, 2 * page, both, flags);
    unsafe { there.write_bytes(b'Z', 2 * page) };
    let now = unsafe { libc::mremap(there.cast(), 2 * page, page, libc::MREMAP_MAYMOVE) };
    assert_ne!(now, libc::MAP_FAILED, "mremap: errno {}", errno());
    // Asked before anything is printed: that may take memory, and it could come to where the second page was.
    let second = in_a_child(|| unsafe { there.add(page).read_volatile() }.into());
    println!("{who}_stays={}", now.cast() == there);
    println!("{who}_first={:#x}", unsafe { there.read_volatile() });
    println!("{who}_second={}", how(second));
    unmap(there, page);
}
fn main() {
    let path = at("mremapsharedshrink.bin");
    let file = new(&path);
    cut(file, 2 * page());
    shrinks("file", file, libc::MAP_SHARED);
    // The file is as long as before.
    println!("file_has={:?}", read_at(file, 1, 2 * page() - 1));
    close(file);
    remove(&path);
    shrinks("anon", -1, libc::MAP_SHARED | libc::MAP_ANONYMOUS);
}
