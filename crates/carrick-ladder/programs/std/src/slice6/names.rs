//! Folders, links and what stat(2) says about a name.
#![allow(dead_code, reason = "no program needs all of it")]

use super::{errno, must};
use std::ffi::{CStr, CString};

#[track_caller]
pub fn make_folder(path: &CString) {
    unsafe { must(libc::mkdir(path.as_ptr(), 0o755)) };
}
#[track_caller]
pub fn remove_folder(path: &CString) {
    unsafe { must(libc::rmdir(path.as_ptr())) };
}
/// Something that leads to `to`.
#[track_caller]
pub fn symlink(to: &CStr, path: &CString) {
    unsafe { must(libc::symlink(to.as_ptr(), path.as_ptr())) };
}
#[track_caller]
pub fn rename(from: &CString, to: &CString) {
    unsafe { must(libc::rename(from.as_ptr(), to.as_ptr())) };
}
/// What stat(2) says about it, which goes where a link leads. Else the error.
pub fn stat(path: &CStr) -> Result<libc::stat, i32> {
    about(path, 0)
}
/// The same for the link itself.
pub fn lstat(path: &CStr) -> Result<libc::stat, i32> {
    about(path, libc::AT_SYMLINK_NOFOLLOW)
}
fn about(path: &CStr, how: i32) -> Result<libc::stat, i32> {
    unsafe {
        let mut stat = core::mem::zeroed();
        match libc::fstatat(libc::AT_FDCWD, path.as_ptr(), &mut stat, how) {
            0 => Ok(stat),
            _ => Err(errno()),
        }
    }
}
pub fn same(one: &libc::stat, other: &libc::stat) -> bool {
    (one.st_dev, one.st_ino) == (other.st_dev, other.st_ino)
}
/// Is it a file, a folder (`S_IFDIR`) or a link?
pub fn is(what: libc::mode_t, stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == what
}
/// What is in a folder, without `.` and `..`, by the alphabet.
#[track_caller]
pub fn names_in(path: &CString) -> Vec<String> {
    let path = path.to_str().expect("a name");
    let entries = std::fs::read_dir(path).expect("read_dir");
    let name = |entry: std::io::Result<std::fs::DirEntry>| entry.expect("an entry").file_name();
    let mut names: Vec<_> = entries
        .map(|entry| name(entry).into_string().expect("UTF-8"))
        .collect();
    names.sort();
    names
}
