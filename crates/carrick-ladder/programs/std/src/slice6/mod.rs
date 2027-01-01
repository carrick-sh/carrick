//! What several of slice 6's programs need. As with slice 5's, it isn't in the library: each change there gives every other program new bytes,
//! and then their records count no more.
#![allow(dead_code, unused_imports, reason = "no program needs all of it")]

pub use conformance_probes::{errno, must};
use std::ffi::CString;

/// A file with this name in the folder where the program works. That is its first argument, or `/dev/shm`, which is a tmpfs.
pub fn at(name: &str) -> CString {
    let folder = std::env::args().nth(1);
    let folder = folder.as_deref().unwrap_or("/dev/shm");
    CString::new(format!("{folder}/{name}")).expect("no zero in it")
}
/// Opens a file that isn't there yet, to read and write it.
#[track_caller]
pub fn new(path: &CString) -> i32 {
    let how = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
    unsafe { must(libc::open(path.as_ptr(), how, 0o644)) }
}
#[track_caller]
pub fn open(path: &CString, how: i32) -> i32 {
    unsafe { must(libc::open(path.as_ptr(), how)) }
}
#[track_caller]
pub fn close(file: i32) {
    unsafe { must(libc::close(file)) };
}
#[track_caller]
pub fn remove(path: &CString) {
    unsafe { must(libc::unlink(path.as_ptr())) };
}
/// Writes all of it at once.
#[track_caller]
pub fn write(file: i32, bytes: &[u8]) {
    let done = unsafe { must(libc::write(file, bytes.as_ptr().cast(), bytes.len())) };
    assert_eq!(done as usize, bytes.len(), "a short write");
}
/// What one read gives, of at most `len` bytes.
#[track_caller]
pub fn read(file: i32, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    let done = unsafe { must(libc::read(file, bytes.as_mut_ptr().cast(), len)) };
    bytes.truncate(done as usize);
    bytes
}
/// The same, `from` there on. The place in the open file stays.
#[track_caller]
pub fn read_at(file: i32, len: usize, from: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    let done = unsafe {
        must(libc::pread(
            file,
            bytes.as_mut_ptr().cast(),
            len,
            from as i64,
        ))
    };
    bytes.truncate(done as usize);
    bytes
}
#[track_caller]
pub fn write_at(file: i32, bytes: &[u8], from: usize) {
    let done = unsafe {
        must(libc::pwrite(
            file,
            bytes.as_ptr().cast(),
            bytes.len(),
            from as i64,
        ))
    };
    assert_eq!(done as usize, bytes.len(), "a short write");
}
/// Everything in the file with this name.
#[track_caller]
pub fn all_of(path: &CString) -> Vec<u8> {
    let file = open(path, libc::O_RDONLY);
    let bytes = read(file, 4096);
    close(file);
    bytes
}
#[track_caller]
pub fn cut(file: i32, len: usize) {
    unsafe { must(libc::ftruncate(file, len as i64)) };
}
/// The error of a call that has to fail, or 0 if it hasn't.
pub fn refused<T: conformance_probes::Answer>(answer: T) -> i32 {
    match answer.failed() {
        true => errno(),
        false => 0,
    }
}
#[track_caller]
pub fn map(file: i32, from: usize, len: usize, prot: i32, flags: i32) -> *mut u8 {
    let at = unsafe { libc::mmap(core::ptr::null_mut(), len, prot, flags, file, from as i64) };
    assert_ne!(at, libc::MAP_FAILED, "mmap: errno {}", errno());
    at.cast()
}
#[track_caller]
pub fn unmap(at: *mut u8, len: usize) {
    unsafe { must(libc::munmap(at.cast(), len)) };
}
pub fn page() -> usize {
    unsafe { must(libc::sysconf(libc::_SC_PAGESIZE)) as usize }
}
/// Forks. The child does this and ends with what it returns, and here is how it ended.
pub fn in_a_child(does: impl FnOnce() -> i32) -> i32 {
    unsafe {
        let child = libc::fork();
        if child == 0 {
            libc::_exit(does())
        }
        conformance_probes::Child::of(child).ended()
    }
}
/// How a child ended, in words.
pub fn how(status: i32) -> String {
    if libc::WIFEXITED(status) {
        return format!("exit:{}", libc::WEXITSTATUS(status));
    }
    match libc::WTERMSIG(status) {
        libc::SIGBUS => "SIGBUS".into(),
        libc::SIGSEGV => "SIGSEGV".into(),
        signal => format!("signal:{signal}"),
    }
}
