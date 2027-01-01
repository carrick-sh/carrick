//! read(2) fd access-mode validation (LTP open09, creat01): read() on a regular
//! file opened write-only (O_WRONLY, e.g. via creat()) → EBADF; a readable fd
//! returns the bytes. carrick read the fd regardless of access mode.
//! Deterministic, line-exact carrick-vs-Linux.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let path = at("readwr_f");
    let file = must(unsafe { libc::creat(path.as_ptr(), 0o644) });
    write(file, b"wxyz");
    let mut byte = 0_u8;
    let to = (&raw mut byte).cast();
    println!(
        "read_wronly_ebadf={}",
        refused(unsafe { libc::read(file, to, 1) }) == libc::EBADF
    );
    close(file);
    let file = open(&path, libc::O_RDONLY);
    println!("read_rdonly={}", read(file, 9) == b"wxyz");
    println!(
        "write_rdonly_ebadf={}",
        refused(unsafe { libc::write(file, to, 1) }) == libc::EBADF
    );
    close(file);
    // Neither of them: only for what needs no rights, such as an `ioctl`.
    let file = open(&path, libc::O_ACCMODE);
    println!(
        "read_neither_ebadf={}",
        refused(unsafe { libc::read(file, to, 1) }) == libc::EBADF
    );
    println!(
        "write_neither_ebadf={}",
        refused(unsafe { libc::write(file, to, 1) }) == libc::EBADF
    );
    close(file);
    println!("file={}", all_of(&path) == b"wxyz");
    remove(&path);
}
