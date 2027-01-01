//! O_DIRECTORY / O_NOFOLLOW open-flag semantics (LTP open08). carrick had the
//! aarch64 fcntl constants wrong — O_DIRECTORY (0o40000) and O_DIRECT (0o200000)
//! were swapped and O_NOFOLLOW was 0o400000 (really 0o100000) — so O_DIRECTORY
//! never triggered the must-be-a-directory check. Deterministic booleans,
//! line-exact carrick-vs-Linux.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::ffi::CString;

fn opens(path: &CString, how: i32) -> i32 {
    let file = unsafe { libc::open(path.as_ptr(), how) };
    if file == -1 {
        return errno();
    }
    close(file);
    0
}
fn main() {
    let [file, folder, link] = ["odir_file", "odir_dir", "odir_link"].map(at);
    close(new(&file));
    unsafe {
        must(libc::mkdir(folder.as_ptr(), 0o755));
        must(libc::symlink(c"odir_dir".as_ptr(), link.as_ptr()));
    }
    let only = libc::O_RDONLY | libc::O_DIRECTORY;
    println!("file_enotdir={}", opens(&file, only) == libc::ENOTDIR);
    println!("folder={}", opens(&folder, only));
    println!(
        "folder_rdwr_eisdir={}",
        opens(&folder, libc::O_RDWR) == libc::EISDIR
    );
    println!(
        "folder_wronly_eisdir={}",
        opens(&folder, libc::O_WRONLY) == libc::EISDIR
    );
    println!("link={}", opens(&link, only));
    let here = libc::O_NOFOLLOW;
    println!("link_nofollow_eloop={}", opens(&link, here) == libc::ELOOP);
    println!(
        "link_only_nofollow_enotdir={}",
        opens(&link, only | here) == libc::ENOTDIR
    );
    remove(&file);
    remove(&link);
    must(unsafe { libc::rmdir(folder.as_ptr()) });
}
