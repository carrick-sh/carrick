//! Conformance probe for VFS mount read/write/readdir and cross-mount boundary semantics.
//!
//! Verifies from inside the guest:
//! 1. Creating and writing to a file on a mounted filesystem (/dev/shm).
//! 2. Reading back the written contents.
//! 3. Listing parent directory (/dev) and discovering the mount entry (shm).
//! 4. Attempting cross-mount rename (/dev/shm -> /tmp) returns EXDEV(18).
//! 5. Attempting cross-mount hard link (/dev/shm -> /tmp) returns EXDEV(18).
//! 6. Same-mount rename (/dev/shm -> /dev/shm) succeeds (rc=0).
//!
//! Deterministic output lines diffed against Linux oracle.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [here, renamed] = ["vfs_mount_test", "vfs_mount_renamed"].map(at);
    let there = c"/tmp/vfs_cross_mount_target".to_owned();
    let file = new(&here);
    write(file, b"payload");
    close(file);
    println!("reread={}", all_of(&here) == b"payload");
    let has = names_in(&c"/dev".to_owned())
        .iter()
        .any(|name| name == "shm");
    println!("parent_readdir_has_mount={has}");
    let another = stat(c"/tmp").expect("stat").st_dev != stat(&here).expect("stat").st_dev;
    println!("another_device={another}");

    let to = |path: &std::ffi::CString| unsafe {
        let renames = refused(libc::rename(here.as_ptr(), path.as_ptr()));
        let links = refused(libc::link(here.as_ptr(), path.as_ptr()));
        format!("rename {renames} link {links}")
    };
    // 18 is EXDEV, and 17 is EEXIST.
    println!("cross_mount={}", to(&there));
    // The same if the name there is taken.
    close(new(&there));
    println!("cross_mount_taken={}", to(&there));
    remove(&there);
    rename(&here, &renamed);
    println!("same_mount_rename={}", all_of(&renamed) == b"payload");
    remove(&renamed);
}
