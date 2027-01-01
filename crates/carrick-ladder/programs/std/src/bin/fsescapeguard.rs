//! SECURITY INVARIANT (regression guard for the --fs host cap-std bypass):
//! a guest must NOT be able to read the CONTENT of a host file outside its rootfs
//! via a symlink. The dangerous vector for an openat(root_fd, rel)+F_GETPATH fast
//! path is an INTERMEDIATE symlink to an absolute host dir: O_NOFOLLOW only guards
//! the FINAL component, so the kernel traverses the intermediate symlink and a
//! naive bypass would read the host file. cap-std prevents it via per-component
//! resolution; the fast path must preserve it (F_GETPATH containment → reject).
//!
//! We assert on CONTENT, not open-success: carrick may open a leaf abs-symlink and
//! return the target path string (a benign quirk) — that is NOT an escape. Escape
//! == the read bytes contain the macOS SystemVersion.plist marker. On Linux the
//! host paths don't exist, so nothing is read → contained. Both sides: contained.
//!
//!  * intermediate_symlink_no_host_read: reading "/tmp/d/SystemVersion.plist" via
//!    an intermediate symlink d -> /System/Library/CoreServices yields no host data
//!  * leaf_symlink_no_host_read: same via a leaf symlink straight to the plist

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let link = at("escguard");
    // What is there on a Mac, and never in a container.
    const FOLDER: &std::ffi::CStr = c"/System/Library/CoreServices";
    symlink(FOLDER, &link);
    println!(
        "folder_enoent={}",
        reads(&at("escguard/SystemVersion.plist")) == Err(libc::ENOENT)
    );
    remove(&link);
    symlink(c"/System/Library/CoreServices/SystemVersion.plist", &link);
    println!("file_enoent={}", reads(&link) == Err(libc::ENOENT));
    remove(&link);

    // Nobody gets above the root, by whatever way.
    let inside = reads(c"/etc/passwd").expect("the image has it");
    println!("has_something={}", !inside.is_empty());
    println!(
        "root={}",
        same(&stat(c"/").expect("stat"), &stat(c"/../..").expect("stat"))
    );
    println!(
        "above_the_root={}",
        reads(c"/../../../etc/passwd").as_ref() == Ok(&inside)
    );
    for to in [
        c"/../../../etc/passwd",
        c"../../../../../../../../../etc/passwd",
    ] {
        symlink(to, &link);
        println!(
            "link_above_the_root={}",
            reads(&link).as_ref() == Ok(&inside)
        );
        remove(&link);
    }
}

fn reads(path: &std::ffi::CStr) -> Result<Vec<u8>, i32> {
    let file = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
    if file < 0 {
        return Err(errno());
    }
    let bytes = read(file, 4096);
    close(file);
    Ok(bytes)
}
