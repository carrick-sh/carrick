//! lsetxattr/lgetxattr/llistxattr/lremovexattr — the symlink-no-follow xattr
//! family. Every existing xattr probe uses the follow variants (setxattr), so
//! carrick's `sys_setxattr_path` follow=false branch (syscall 6, lsetxattr) was
//! exercised by no probe. On a NON-symlink the l*-variants behave identically to
//! the plain variants (the clean deterministic gate); on a symlink they operate
//! on the link itself, and `user.*` xattrs on a symlink are rejected with EPERM
//! on Linux — we print that errno so the diff documents whatever carrick does.
//! Output is booleans + a fixed errno number, so it diffs line-exact vs Linux.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;
use std::ffi::{CStr, CString};

const NAME: &CStr = c"user.carrick";

/// What `lgetxattr` gives.
fn get(path: &CString) -> Result<Vec<u8>, i32> {
    let mut bytes = [0u8; 64];
    let len =
        unsafe { libc::lgetxattr(path.as_ptr(), NAME.as_ptr(), bytes.as_mut_ptr().cast(), 64) };
    match refused(len) {
        0 => Ok(bytes[..len as usize].to_vec()),
        error => Err(error),
    }
}
fn set(path: &CString, name: &CStr, value: &[u8]) -> i32 {
    let (at, len) = (value.as_ptr().cast(), value.len());
    refused(unsafe { libc::lsetxattr(path.as_ptr(), name.as_ptr(), at, len, 0) })
}
fn main() {
    let [file, link] = ["lxattr_f", "lxattr_l"].map(at);
    close(new(&file));
    symlink(&file, &link);
    println!("set={} get={:?}", set(&file, NAME, b"v"), get(&file));
    println!("set_again={} get={:?}", set(&file, NAME, b""), get(&file));
    let mut list = [0u8; 128];
    let len = must(unsafe { libc::llistxattr(file.as_ptr(), list.as_mut_ptr().cast(), 128) });
    let has = list[..len as usize]
        .split(|byte| *byte == 0)
        .any(|name| name == NAME.to_bytes());
    println!("list_has_it={has}");
    // A link may have none of a user's own.
    println!("link_set_eperm={}", set(&link, NAME, b"v") == libc::EPERM);
    println!("link_get={:?}", get(&link));
    must(unsafe { libc::lremovexattr(file.as_ptr(), NAME.as_ptr()) });
    println!("removed_enodata={}", get(&file) == Err(libc::ENODATA));
    let again = refused(unsafe { libc::lremovexattr(file.as_ptr(), NAME.as_ptr()) });
    println!("remove_again_enodata={}", again == libc::ENODATA);
    remove(&link);
    remove(&file);
}
