//! Path-resolution errno synthesis: ENAMETOOLONG (component > NAME_MAX / path
//! > PATH_MAX) and ENOTDIR (a non-directory used as an intermediate path
//! component). carrick lacked both — a too-long path wrongly SUCCEEDED, and
//! traversing through a regular file returned ENOENT. Stands in for the
//! ENAMETOOLONG/ENOTDIR subtests across LTP lstat02/stat03/truncate03/open13/
//! mkdir02/readlink03/chdir04/statfs03/… (the shared resolver gap).
//!
//! (ELOOP — too many symlink hops — is a separate resolver change and is not
//! asserted here yet.)
//!
//! Invariants:
//!   1. stat() of a path with a > 255-byte component → -1/ENAMETOOLONG.
//!   2. stat() of "/etc/hostname/foo" (intermediate is a regular file) →
//!      -1/ENOTDIR.
//!   3. mkdir() with a too-long final component → -1/ENAMETOOLONG.
//!   4. a normal stat still succeeds (no false positive).

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::ffi::CString;

fn stat(path: &CString) -> i32 {
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    refused(unsafe { libc::stat(path.as_ptr(), &mut stat) })
}
fn main() {
    let [long, longer] = [255, 256].map(|len| at(&"a".repeat(len)));
    println!("name_of_255_enoent={}", stat(&long) == libc::ENOENT);
    println!(
        "name_of_256_enametoolong={}",
        stat(&longer) == libc::ENAMETOOLONG
    );
    let makes = |path: &CString| refused(unsafe { libc::mkdir(path.as_ptr(), 0o755) });
    println!(
        "mkdir_256_enametoolong={}",
        makes(&longer) == libc::ENAMETOOLONG
    );
    println!("mkdir_255={}", makes(&long));
    must(unsafe { libc::rmdir(long.as_ptr()) });

    // A whole path has at most 4,095 bytes.
    let [most, more] = [4095, 4096].map(|len| CString::new("/".repeat(len)).expect("no zero"));
    println!("path_of_4095={}", stat(&most));
    println!(
        "path_of_4096_enametoolong={}",
        stat(&more) == libc::ENAMETOOLONG
    );

    // A file is no folder, and a folder may have a stroke behind its name.
    let [file, below, behind] = ["hostname", "hostname/foo", "hostname/"].map(at);
    close(new(&file));
    println!("file={}", stat(&file));
    println!("below_a_file_enotdir={}", stat(&below) == libc::ENOTDIR);
    println!(
        "file_with_a_stroke_enotdir={}",
        stat(&behind) == libc::ENOTDIR
    );
    println!("empty_enoent={}", stat(&CString::default()) == libc::ENOENT);
    remove(&file);
    println!("below_nothing_enoent={}", stat(&below) == libc::ENOENT);
}
