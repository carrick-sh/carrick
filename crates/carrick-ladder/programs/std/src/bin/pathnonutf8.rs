//! Non-UTF-8 (undecodable) PATHNAME round-trip probe.
//!
//! Linux pathnames are opaque BYTE strings: any byte except `/` (0x2F) and NUL
//! is legal in a filename. A program (CPython via PEP 383 surrogateescape, or
//! any C program with a raw `char*`) can create `b"/tmp/cr_\xff\xfe_x"` and the
//! kernel stores those bytes verbatim; a later `open`/`stat`/`getdents` by the
//! SAME bytes round-trips. carrick used to read guest paths as a Rust `String`
//! and rejected non-UTF-8 with EINVAL, so `open(b"...\xff...")` errored where
//! Linux succeeds. This probe pins the round-trip.
//!
//! Deterministic only: BOOLEANS and the small written byte count — never an
//! inode/dev/timestamp (those differ across machines/runs). All names are
//! UNIQUE per kind so concurrent runs can't collide.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::{ffi::CString, os::unix::ffi::OsStrExt};

/// Not one of these two bytes is ever in UTF-8.
const NAME: &[u8] = b"cr_nonutf8_\xff\xfe_probe";

fn main() {
    let folder = at("nonutf8");
    must(unsafe { libc::mkdir(folder.as_ptr(), 0o755) });
    let path = CString::new([folder.as_bytes(), b"/", NAME].concat()).expect("no zero");
    let file = new(&path);
    write(file, b"hi");
    close(file);
    println!("all_of_it={}", all_of(&path) == b"hi");
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    must(unsafe { libc::stat(path.as_ptr(), &mut stat) });
    println!("len={}", stat.st_size);
    let names: Vec<_> = std::fs::read_dir(folder.to_str().expect("a name"))
        .expect("read_dir")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    println!("names={}", names.len());
    println!(
        "the_same_bytes={}",
        names.iter().all(|name| name.as_bytes() == NAME)
    );
    remove(&path);
    let gone = refused(unsafe { libc::access(path.as_ptr(), libc::F_OK) });
    println!("gone_enoent={}", gone == libc::ENOENT);
    must(unsafe { libc::rmdir(folder.as_ptr()) });
}
