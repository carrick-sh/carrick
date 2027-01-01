//! preadv(2) fd access-mode validation (LTP preadv02 "not open for reading"
//! case): preadv reads the fd, so a write-only (O_WRONLY) descriptor → EBADF,
//! while a readable fd returns the bytes. carrick read the fd regardless of its
//! access mode. Deterministic, line-exact carrick-vs-Linux.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let path = at("preadv_f");
    let file = new(&path);
    write(file, b"abcd");
    close(file);
    let mut bytes = [0u8; 4];
    let into = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: 4,
    };
    let file = open(&path, libc::O_WRONLY);
    let error = refused(unsafe { libc::preadv(file, &into, 1, 0) });
    println!("preadv_wronly_ebadf={}", error == libc::EBADF);
    close(file);
    let file = open(&path, libc::O_RDONLY);
    let done = unsafe { libc::preadv(file, &into, 1, 0) };
    println!("preadv_rdonly_reads4={}", done == 4 && &bytes == b"abcd");
    close(file);
    remove(&path);
}
