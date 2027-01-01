//! mmap/munmap errno + behavioral conformance (LTP mmap08, munmap01, munmap02):
//!  - mmap() on a closed fd for a file mapping fails with EBADF (carrick gave
//!    EINVAL); LTP mmap08.
//!  - munmap() of a validly-mapped region (MAP_SHARED file, then MAP_PRIVATE
//!    file) returns success — carrick treated the MAP_SHARED file mapping (a
//!    high-VA alias) as out-of-range and returned EINVAL; LTP munmap01/02.
//! Deterministic booleans, diffed line-exact carrick-vs-Linux. Needs `--fs
//! host` so the MAP_SHARED file leg engages the real host page cache.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

const BOTH: i32 = libc::PROT_READ | libc::PROT_WRITE;

/// The error of a mapping that has to fail.
fn no_map(file: i32, len: usize, flags: i32, from: usize) -> i32 {
    let at = unsafe { libc::mmap(core::ptr::null_mut(), len, BOTH, flags, file, from as i64) };
    if at == libc::MAP_FAILED { errno() } else { 0 }
}
fn main() {
    let (path, page) = (at("mm"), page());
    let file = new(&path);
    cut(file, page);
    let shared = libc::MAP_SHARED;
    // No file has this number. That is said before anybody looks at the length.
    println!(
        "bad_file_ebadf={}",
        no_map(99, page, shared, 0) == libc::EBADF
    );
    println!(
        "bad_file_len0_ebadf={}",
        no_map(99, 0, shared, 0) == libc::EBADF
    );
    println!("len0_einval={}", no_map(file, 0, shared, 0) == libc::EINVAL);
    println!(
        "from_1_einval={}",
        no_map(file, page, shared, 1) == libc::EINVAL
    );
    println!(
        "no_kind_einval={}",
        no_map(file, page, 0, 0) == libc::EINVAL
    );
    for (who, flags) in [("shared", shared), ("private", libc::MAP_PRIVATE)] {
        let there = map(file, 0, page, BOTH, flags);
        unmap(there, page);
        // Nothing is there any more, and to take it away again is no error. Nothing is printed before: that may take memory there.
        let gone = in_a_child(|| unsafe { there.read_volatile() }.into());
        unmap(there, page);
        println!("{who}_after_munmap={}", how(gone));
    }
    let unaligned = (page + 1) as *mut libc::c_void;
    let error = refused(unsafe { libc::munmap(unaligned, page) });
    println!("munmap_unaligned_einval={}", error == libc::EINVAL);
    let error = refused(unsafe { libc::munmap(page as *mut libc::c_void, 0) });
    println!("munmap_len0_einval={}", error == libc::EINVAL);
    close(file);
    remove(&path);
}
