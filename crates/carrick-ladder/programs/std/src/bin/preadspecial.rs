//! Positional/vector read errno on special fds:
//!   - pread on a pipe (non-seekable) → ESPIPE.
//!   - pread on a directory → EISDIR.
//!   - readv on a directory → EISDIR.
//!   - pread on a regular file still succeeds (no false positive).
//! carrick previously returned EINVAL for the pipe/dir cases. Stands in for LTP
//! pread02 and the directory case of readv02. Deterministic booleans, diffed
//! line-exact carrick-vs-Linux.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let mut buffer = [0_u8; 16];
    let to = buffer.as_mut_ptr();
    let into = libc::iovec {
        iov_base: to.cast(),
        iov_len: 16,
    };
    let (reads, writes) = conformance_probes::pipe2();
    let folder = at("pread_dir");
    must(unsafe { libc::mkdir(folder.as_ptr(), 0o755) });
    let dir = open(&folder, libc::O_RDONLY | libc::O_DIRECTORY);
    unsafe {
        let error = refused(libc::pread(reads, to.cast(), 16, 0));
        println!("pread_pipe_espipe={}", error == libc::ESPIPE);
        let error = refused(libc::pwrite(writes, to.cast(), 16, 0));
        println!("pwrite_pipe_espipe={}", error == libc::ESPIPE);
        let error = refused(libc::read(dir, to.cast(), 16));
        println!("read_dir_eisdir={}", error == libc::EISDIR);
        let error = refused(libc::pread(dir, to.cast(), 16, 0));
        println!("pread_dir_eisdir={}", error == libc::EISDIR);
        let error = refused(libc::readv(dir, &into, 1));
        println!("readv_dir_eisdir={}", error == libc::EISDIR);
    }
    for file in [reads, writes, dir] {
        close(file);
    }
    must(unsafe { libc::rmdir(folder.as_ptr()) });
    let path = at("pread_probe");
    let file = new(&path);
    write(file, b"hello");
    println!("pread_file={}", read_at(file, 9, 1) == b"ello");
    let error = refused(unsafe { libc::pread(file, to.cast(), 5, -1) });
    println!("pread_before_it_einval={}", error == libc::EINVAL);
    close(file);
    remove(&path);
}
